from fastapi import FastAPI, UploadFile, HTTPException
from fastapi.responses import HTMLResponse
from pathlib import Path
from io import BytesIO
from PIL import Image
import base64
import re
from amazon.ion import simpleion
from itertools import islice

app = FastAPI(title="KFX Inspector")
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
                structure["ion_preview"] = [repr(v)[:1000] for v in values[:20]]
            except Exception as exc:
                structure["ion_error"] = type(exc).__name__
    images = []
    if not protected:
        pos = 0
        for _ in range(64):
            start = data.find(b"\xff\xd8\xff", pos)
            if start < 0:
                break
            end = data.find(b"\xff\xd9", start + 3)
            if end < 0:
                break
            pos = end + 2
            try:
                with Image.open(BytesIO(data[start:pos])) as im:
                    if im.format != "JPEG" or im.width * im.height > 12000000:
                        continue
                    width, height = im.size
                    im.load()
                    im.thumbnail((1000, 1000))
                    out = BytesIO()
                    im.convert("RGB").save(out, "JPEG")
                    images.append({"offset": start, "width": width, "height": height, "bytes": pos-start, "src": base64.b64encode(out.getvalue()).decode("ascii")})
            except (OSError, ValueError, Image.DecompressionBombError):
                continue
    return {"name": file.filename, "size": len(data), "format": kind, "protected": protected, "hex": "\n".join(rows), "structure": structure, "images": images}
