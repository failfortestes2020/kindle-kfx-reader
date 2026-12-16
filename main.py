from fastapi import FastAPI, UploadFile, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.middleware.trustedhost import TrustedHostMiddleware
import hashlib
from pathlib import Path
from io import BytesIO
from PIL import Image
import base64
import re
import json
import xml.etree.ElementTree as ET
import struct
from kfx_parser import parse_cont
from amazon.ion import simpleion
from itertools import islice
from collections.abc import Mapping

def ion_text_values(data):
    """Read string values from binary Ion without resolving field symbols."""
    def vu(pos, end):
        n = 0
        for _ in range(10):
            if pos >= end:
                raise ValueError("Truncated VarUInt")
            b = data[pos]
            pos += 1
            n = (n << 7) | (b & 127)
            if b & 128:
                return n, pos
        raise ValueError("Oversized VarUInt")
    def walk(pos, end, depth=0, fields=False):
        if depth > 32:
            raise ValueError("Ion nesting limit")
        while pos < end:
            if fields:
                _, pos = vu(pos, end)
            if data[pos:pos+4] == b"\xe0\x01\x00\xea":
                pos += 4
                continue
            if pos >= end:
                raise ValueError("Missing descriptor")
            t, n = divmod(data[pos], 16)
            pos += 1
            if n == 15 or t == 1:
                continue
            if n == 14 or (t == 13 and n == 1):
                n, pos = vu(pos, end)
            stop = pos + n
            if stop > end:
                raise ValueError("Ion value outside entity")
            if t == 8:
                yield data[pos:stop].decode("utf-8")
            elif t in (11, 12, 13):
                yield from walk(pos, stop, depth+1, t == 13)
            elif t == 14:
                ann, inner = vu(pos, stop)
                if inner + ann > stop:
                    raise ValueError("Invalid annotations")
                yield from walk(inner+ann, stop, depth+1)
            pos = stop
    return list(walk(0, len(data)))

def ion_index(data):
    """Index numeric field IDs, annotations and symbol values without guessing names."""
    fields, annotations, symbols = set(), set(), set()
    def vu(p, end):
        value = 0
        for _ in range(10):
            if p >= end:
                raise ValueError("Truncated VarUInt")
            b = data[p]
            p += 1
            value = (value << 7) | (b & 127)
            if b & 128:
                return value, p
        raise ValueError("VarUInt too long")
    def walk(p, end, depth=0, struct_fields=False):
        if depth > 32:
            raise ValueError("Depth limit")
        while p < end:
            if not struct_fields and data[p:p+4] == b"\xe0\x01\x00\xea":
                p += 4
                continue
            if struct_fields:
                sid, p = vu(p, end)
                fields.add(sid)
            if p >= end:
                raise ValueError("Missing descriptor")
            t, n = divmod(data[p], 16)
            p += 1
            if n == 15 or t == 1:
                continue
            if n == 14 or (t == 13 and n == 1):
                n, p = vu(p, end)
            stop = p + n
            if stop > end:
                raise ValueError("Invalid value bounds")
            if t == 7 and n <= 8:
                symbols.add(int.from_bytes(data[p:stop], "big"))
            elif t in (11, 12, 13):
                walk(p, stop, depth+1, t == 13)
            elif t == 14:
                count, q = vu(p, stop)
                aend = q + count
                if aend >= stop:
                    raise ValueError("Invalid annotation bounds")
                while q < aend:
                    sid, q = vu(q, aend)
                    annotations.add(sid)
                walk(aend, stop, depth+1)
            p = stop
    walk(0, len(data))
    return {"field_ids": sorted(fields), "annotation_ids": sorted(annotations), "symbol_ids": sorted(symbols)}

app = FastAPI(title="KFX Inspector")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]"])
LIMIT = 32 * 1024 * 1024

@app.get("/", response_class=HTMLResponse)
def home():
    return Path(__file__).with_name("index.html").read_text(encoding="utf-8")

@app.post("/inspect")
async def inspect(file: UploadFile):
    data = await file.read(LIMIT + 1)
    await file.close()
    if len(data) > LIMIT:
        raise HTTPException(413, "Arquivo acima de 32 MiB")
    protected = data.startswith(b"\xeaDRMION\xee")
    kind = "DRMION" if protected else "CONT" if data.startswith(b"CONT") else "Ion binario" if data.startswith(b"\xe0\x01\x00\xea") else "Desconhecido"
    if (file.filename or "").lower().endswith(".voucher"):
        markers = [s for s in ("ProtectedData", "CLIENT_ID", "AES", "AES/CBC/PKCS5Padding", "HmacSHA256", "KindleUnlimited", "client_restrictions", "ClippingLimit", "TextToSpeechDisabled") if s.encode() in data]
        restrictions = {}
        for key in ("ClippingLimit", "TextToSpeechDisabled"):
            match = re.search(key.encode() + rb"\xb9[\x81-\x85]([0-9]+|true|false)", data)
            if match:
                restrictions[key] = match.group(1).decode("ascii")
        return {"name": file.filename, "size": len(data), "format": "Voucher", "protected": protected, "hex": "[Oculto para proteger identificadores de licenca]", "images": [], "reader_text": None, "structure": {"role": "Licenca", "asin": None, "license_inspection": {"authorization": "not_verified", "reader_available": False, "ion_header": kind == "Ion binario", "markers": markers, "restrictions_candidates": restrictions, "note": "Indicadores por assinatura; autenticidade e vigencia nao verificadas."}}}
    rows = []
    for offset in range(0, min(len(data), 4096), 16):
        chunk = data[offset:offset+16]
        rows.append(f"{offset:08X}  {chunk.hex(' '):47}  " + "".join(chr(b) if 32 <= b < 127 else "." for b in chunk))
    structure = {"header": kind, "bytes": len(data), "ion_markers": [], "ion_preview": [], "strings": []}
    if not protected and not (file.filename or "").endswith(".voucher"):
        structure["ion_markers"] = [m.start() for m in islice(re.finditer(b"\\xe0\\x01\\x00\\xea", data), 32)]
        structure["strings"] = [m.group().decode("ascii")[:160] for m in islice(re.finditer(rb"[ -~]{8,}", data[:65536]), 40)]
        if kind == "Ion binario" and len(data) <= 262144:
            try:
                values = simpleion.loads(data, single_value=False)
                def ion_node(v, depth=0):
                    if depth >= 8:
                        return "[limite de profundidade]"
                    if isinstance(v, Mapping):
                        return [{"field": str(k), "value": ion_node(x, depth+1)} for k, x in islice(v.items(), 50)]
                    if isinstance(v, (list, tuple)):
                        return [ion_node(x, depth+1) for x in v[:50]]
                    return repr(v)[:500]
                structure["ion_preview"] = [ion_node(v) for v in values[:20]]
            except Exception as exc:
                structure["ion_error"] = type(exc).__name__
    if protected:
        structure["header_markers"] = [label.decode() for label in (b"ProtectedData", b"AES/CBC/PKCS5Padding", b"SHA256withRSA", b"LZMA") if label in data[:4096]]
        structure["ion_markers"] = [m.start() for m in islice(re.finditer(re.escape(bytes.fromhex("e00100ea")), data[:4096]), 32)]
    elif kind == "CONT" and len(data) >= 10:
        structure["container_header"] = {"version_candidate": struct.unpack_from("<H", data, 4)[0], "header_length_candidate": struct.unpack_from("<I", data, 6)[0], "note": "Campos experimentais; tabela de fragmentos ainda nao validada"}
    elif kind == "Desconhecido" and len(data) <= 262144:
        try:
            decoded = data.decode("utf-8-sig")
            if decoded.lstrip().startswith(("{", "[")):
                structure["document"] = json.loads(decoded)
                kind = "JSON"
            elif decoded.lstrip().startswith("<") and "<!DOCTYPE" not in decoded.upper() and "<!ENTITY" not in decoded.upper():
                root = ET.fromstring(decoded)
                def node(e, depth=0):
                    return {"tag": e.tag, "attributes": e.attrib, "text": (e.text or "").strip(), "children": [node(x, depth+1) for x in list(e)[:100]] if depth < 12 else []}
                structure["document"] = node(root)
                kind = "XML"
        except (ValueError, ET.ParseError, RecursionError):
            pass
    if kind == "CONT" and len(data) >= 10:
        end = structure["container_header"]["header_length_candidate"]
        structure["container_header"]["length_in_bounds"] = 10 <= end <= len(data)
        structure["container_header"]["header_preview"] = data[10:min(end, 138)].hex(" ") if 10 <= end <= len(data) else ""
    reader_text = None
    if not protected and (file.filename or "").lower().endswith(".txt") and len(data) <= 262144:
        try:
            reader_text = data.decode("utf-8-sig")
            kind = "Texto UTF-8"
        except UnicodeError:
            pass
    name = file.filename or ""
    asin_match = re.search(r"(?i)(?:^|[/\\\\])([A-Z0-9]{10})_EBOK(?:[./\\\\]|$)", name)
    structure["asin"] = asin_match.group(1).upper() if asin_match else None
    structure["license_inspection"] = {"voucher_file": name.lower().endswith(".voucher"), "drmion_detected": protected, "authorization": "not_verified", "reader_available": not protected and not name.lower().endswith(".voucher"), "note": "File indicators do not establish a valid license."}
    structure["sha256"] = hashlib.sha256(data).hexdigest()
    suffix = name.lower()
    structure["role"] = next((role for ext, role in [(".azw.res","Recursos"),(".azw.md","Metadados"),(".mbpv2","Anotacoes"),(".phl","Destaques"),(".voucher","Licenca"),(".azw","Conteudo")] if suffix.endswith(ext)), "Outro")
    structure["header"] = kind
    entities = []
    if kind == "CONT":
        try:
            structure["kfx"] = parse_cont(data)
            entities = structure["kfx"]["entities"]
        except ValueError as exc:
            structure["kfx_error"] = str(exc)
    if entities:
        from collections import Counter
        structure["entity_types"] = dict(Counter(e["type_id"] for e in entities))
        fragments = []
        entity_ids = {e["id"] for e in entities}
        semantic = []
        for e in entities:
            if e["payload_format"] != "Ion" or e["payload_size"] > 262144:
                continue
            start = e["payload_offset"]
            try:
                info = ion_index(data[start:start+e["payload_size"]])
                info["candidate_links"] = sorted(set(info["symbol_ids"]) & entity_ids - {e["id"]})
                semantic.append({"id": e["id"], "type_id": e["type_id"], **info})
            except ValueError as exc:
                semantic.append({"id": e["id"], "error": str(exc)})
        structure["semantic_index"] = semantic
        structure["semantic_note"] = "Numeric symbols only; candidate links are not verified reading order."
        for e in entities:
            if e["type_id"] != 145 or e["payload_format"] != "Ion":
                continue
            start = e["payload_offset"]
            if e["payload_size"] > 262144:
                continue
            try:
                texts = ion_text_values(data[start:start+e["payload_size"]])
                fragments.append({"id": e["id"], "texts": texts})
            except Exception as exc:
                fragments.append({"id": e["id"], "error": type(exc).__name__ + ": " + str(exc)[:200]})
        fragments.sort(key=lambda f: f["id"])
        structure["reading_order"] = "numeric entity ID (experimental)"
        structure["text_fragments"] = fragments
        structure["text_stats"] = {"decoded": sum(bool(f.get("texts")) for f in fragments), "errors": sum("error" in f for f in fragments), "strings": sum(len(f.get("texts", [])) for f in fragments), "words": sum(len(s.split()) for f in fragments for s in f.get("texts", []))}
        if any(f.get("texts") for f in fragments):
            reader_text = "\n\n".join(s for f in fragments for s in f.get("texts", []))
            headings = list(re.finditer(r"(?m)^(?:Chapter|Letter|Capítulo|Carta)\s+\d+\s*$", reader_text))
            structure["headings"] = [{"title": m.group().strip(), "offset": m.start()} for m in headings]
    images = []
    if not protected and kind == "CONT":
        for entity in [e for e in entities if e["payload_format"] == "JPEG"][:64]:
            if entity["payload_format"] != "JPEG":
                continue
            start = entity["payload_offset"]
            pos = start + entity["payload_size"]
            try:
                with Image.open(BytesIO(data[start:pos])) as im:
                    if im.format != "JPEG" or im.width * im.height > 12000000:
                        continue
                    width, height = im.size
                    im.load()
                    im.thumbnail((1000, 1000))
                    out = BytesIO()
                    im.convert("RGB").save(out, "JPEG")
                    images.append({"entity_id": entity["id"], "offset": start, "width": width, "height": height, "bytes": pos-start, "src": base64.b64encode(out.getvalue()).decode("ascii"), "original": base64.b64encode(data[start:pos]).decode("ascii")})
            except (OSError, ValueError, Image.DecompressionBombError):
                continue
    return {"name": file.filename, "size": len(data), "format": kind, "protected": protected, "hex": "\n".join(rows), "structure": structure, "images": images, "reader_text": reader_text}
