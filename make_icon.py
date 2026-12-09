from PIL import Image
import struct
from pathlib import Path
im=Image.open("assets/FlowLink-icon.png").convert("RGBA").resize((256,256),Image.Resampling.LANCZOS)
im.save("FlowLink.ico",sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
im.save("FlowLink-icon.png")
# COFF resource object built with clang, .rsrc directory entries. Each data entry RVA has ADDR32NB relocation.
b=Path('FlowLink.ico').read_bytes();_,_,n=struct.unpack_from('<HHH',b);icons=[];group=bytearray(struct.pack('<HHH',0,1,n))
for i in range(n):
 w,h,cc,res,planes,bpp,size,off=struct.unpack_from('<BBBBHHII',b,6+16*i);icons.append(b[off:off+size]);group+=struct.pack('<BBBBHHIH',w,h,cc,res,planes,bpp,size,i+1)
# directories: root types 3 (RT_ICON), 14 (RT_GROUP_ICON)
lines=['.section .rsrc,"dr"','.p2align 2','root:','.long 0,0','.short 0,0,0,2','.long 3, 0x80000000 + (icon_dir-root)','.long 14, 0x80000000 + (group_dir-root)','icon_dir:','.long 0,0',f'.short 0,0,0,{n}']
for i in range(n):lines.append(f'.long {i+1}, 0x80000000 + (icon_lang_{i}-root)')
lines+=['group_dir:','.long 0,0','.short 0,0,0,1','.long 1, 0x80000000 + (group_lang-root)']
for i in range(n):lines += [f'icon_lang_{i}:','.long 0,0','.short 0,0,0,1',f'.long 1033, icon_entry_{i}-root']
lines+=['group_lang:','.long 0,0','.short 0,0,0,1','.long 1033, group_entry-root']
for i,img in enumerate(icons):lines += [f'icon_entry_{i}:',f'.rva icon_data_{i}',f'.long {len(img)},0,0']
lines+=['group_entry:','.rva group_data',f'.long {len(group)},0,0']
for i,img in enumerate(icons):
 f=f'icon_{i}.bin';Path(f).write_bytes(img);lines += ['.p2align 2',f'icon_data_{i}:',f'.incbin "{f}"']
Path('icon_group.bin').write_bytes(group);lines+=['.p2align 2','group_data:','.incbin "icon_group.bin"','.p2align 2'];Path('icon.s.tmp').write_text('\n'.join(lines)+'\n')
