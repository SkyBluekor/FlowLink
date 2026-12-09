import struct
from pathlib import Path
p=Path('icon_windows_amd64.syso');b=bytearray(p.read_bytes());_,n,_,sym,ns,opt,_=struct.unpack_from('<HHIIIHH',b)
for i in range(n):
 o=20+opt+40*i
 if b[o:o+8].rstrip(b'\0')!=b'.rsrc':continue
 size,raw,rel=struct.unpack_from('<III',b,o+16);nr=struct.unpack_from('<H',b,o+32)[0]
 for j in range(nr):
  off,idx,kind=struct.unpack_from('<IIH',b,rel+10*j)
  if kind!=3: raise ValueError(kind)
  value=struct.unpack_from('<I',b,sym+18*idx+8)[0]
  struct.pack_into('<I',b,raw+off,value)
p.write_bytes(b)
