"""Experimental parser for accessible CONT v2 / ENTY v1 containers."""
import struct

def parse_cont(data):
    if len(data)<18 or data[:4]!=b"CONT":
        raise ValueError("Invalid CONT header")
    version, base = struct.unpack_from("<HI", data, 4)
    if version!=2 or not 18<=base<=len(data):
        raise ValueError("Unsupported CONT version or header")
    entities=[]
    cursor=18
    while cursor+4<=base:
        if data[cursor:cursor+4]==bytes.fromhex("e00100ea"):
            return {"version":version,"payload_offset":base,"table_end":cursor,"entities":entities}
        if cursor+24>base or len(entities)>=4096:
            break
        ident, kind, offset, size=struct.unpack_from("<IIQQ",data,cursor)
        start=base+offset
        end=start+size
        if size<10 or end>len(data) or data[start:start+4]!=b"ENTY":
            raise ValueError("Invalid entity bounds or signature")
        ev, header=struct.unpack_from("<HI",data,start+4)
        if ev!=1 or not 10<=header<=size:
            raise ValueError("Unsupported ENTY header")
        payload=start+header
        entities.append({"id":ident,"type_id":kind,"offset":start,"size":size,"header_size":header,"payload_offset":payload,"payload_size":end-payload,"payload_format":"JPEG" if data[payload:payload+3]==b"\xff\xd8\xff" else "Ion" if data[payload:payload+4]==bytes.fromhex("e00100ea") else "Unknown"})
        cursor+=24
    raise ValueError("Entity table terminator not found")
