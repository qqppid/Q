import frida, sys, time, json, shutil, os

src = os.path.abspath("CaptainHook.exe")
patched = os.path.abspath("CaptainHook_patched.exe")
b = bytearray(open(src, "rb").read())
off = 0x400 + (0x16b57 - 0x1000)         # VA 0x140016b57
assert b[off] == 0x75, hex(b[off])
b[off] = 0xEB                             # jne -> jmp (skip the "End" terminator)
open(patched, "wb").write(b)

SCRIPT = r"""
var p = Module.findExportByName('gdiplus.dll','GdipDrawLineI');
Interceptor.attach(p, { onEnter: function(a){
  send({x1:a[2].toInt32(), y1:a[3].toInt32(), x2:a[4].toInt32(), y2:a[5].toInt32()});
}});
"""
lines=[]
def on_msg(m,d):
    if m['type']=='send' and 'x1' in m['payload']:
        lines.append([m['payload'][k] for k in ('x1','y1','x2','y2')])
        if len(lines) >= 20000: 
            try: frida.kill(pid)
            except: pass

pid = frida.spawn([patched])
s = frida.attach(pid)
sc = s.create_script(SCRIPT); sc.on('message', on_msg); sc.load()
frida.resume(pid)
time.sleep(5)
try: frida.kill(pid)
except: pass
json.dump(lines, open("lines_patched.json","w"))
print("captured", len(lines), "segments")
if lines:
    xs=[v for t in lines for v in (t[0],t[2])]; ys=[v for t in lines for v in (t[1],t[3])]
    print("x",min(xs),max(xs),"y",min(ys),max(ys))
