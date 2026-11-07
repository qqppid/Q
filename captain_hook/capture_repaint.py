import frida, sys, time, json, os, ctypes
from ctypes import wintypes

exe = os.path.abspath("CaptainHook.exe")
SCRIPT = r"""
var epoch = 0;
rpc.exports = { setepoch: function(e){ epoch = e; } };
var p = Module.findExportByName('gdiplus.dll','GdipDrawLineI');
Interceptor.attach(p, { onEnter: function(a){
  send({e:epoch, x1:a[2].toInt32(), y1:a[3].toInt32(), x2:a[4].toInt32(), y2:a[5].toInt32()});
}});
"""
groups={}
def on_msg(m,d):
    if m['type']=='send' and 'x1' in m['payload']:
        p=m['payload']; groups.setdefault(p['e'],[]).append([p['x1'],p['y1'],p['x2'],p['y2']])

pid = frida.spawn([exe]); s = frida.attach(pid)
sc = s.create_script(SCRIPT); sc.on('message', on_msg); sc.load(); frida.resume(pid)
u = ctypes.windll.user32
u.FindWindowW.restype = wintypes.HWND
time.sleep(2.0)
hwnd = 0
for _ in range(20):
    hwnd = u.FindWindowW(None, "CaptainHook")
    if hwnd: break
    time.sleep(0.3)
print("hwnd", hwnd)
for e in range(1, 60):
    sc.exports_sync.setepoch(e)
    u.InvalidateRect(wintypes.HWND(hwnd), None, True)
    u.UpdateWindow(wintypes.HWND(hwnd))
    time.sleep(0.12)
time.sleep(0.5)
try: frida.kill(pid)
except: pass
json.dump(groups, open("repaint.json","w"))
# summary: distinct stroke-sets
sigs = {}
for e,segs in groups.items():
    sig = tuple(tuple(s) for s in segs)
    sigs.setdefault(sig, []).append(e)
print("paints:", len(groups), "distinct stroke-sets:", len(sigs))
for sig, es in list(sigs.items())[:12]:
    print("epochs", es[:4], "nseg", len(sig), "first", sig[0] if sig else None)
