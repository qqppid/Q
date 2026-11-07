import frida, sys, time, json, os, ctypes
from ctypes import wintypes
exe = os.path.abspath("CaptainHook.exe")
SCRIPT = r"""
var draws=0;
rpc.exports={ draws:function(){return draws;} };
Interceptor.attach(Module.findExportByName('gdiplus.dll','GdipDrawLineI'),{onEnter:function(a){draws++;}});
var mb = Module.findExportByName('user32.dll','MessageBoxW');
Interceptor.attach(mb,{onEnter:function(a){
  var txt = a[1].isNull()? "<null>" : a[1].readUtf16String();
  var cap = a[2].isNull()? "<null>" : a[2].readUtf16String();
  send({mb:true, text:txt, caption:cap});
}});
"""
msgs=[]
def on_msg(m,d):
    if m['type']=='send' and m['payload'].get('mb'):
        msgs.append(m['payload']); print("MESSAGEBOX text=%r caption=%r"%(m['payload']['text'],m['payload']['caption']))
pid=frida.spawn([exe]); s=frida.attach(pid); sc=s.create_script(SCRIPT); sc.on('message',on_msg); sc.load(); frida.resume(pid)
u=ctypes.windll.user32; u.FindWindowW.restype=wintypes.HWND
time.sleep(2)
hwnd=0
for _ in range(20):
    hwnd=u.FindWindowW(None,"CaptainHook")
    if hwnd: break
    time.sleep(0.3)
print("hwnd",hwnd)
last=0
for i in range(400):
    u.InvalidateRect(wintypes.HWND(hwnd),None,True); u.UpdateWindow(wintypes.HWND(hwnd))
    time.sleep(0.02)
    if i%50==0:
        try: print("frame",i,"total draws",sc.exports_sync.draws())
        except: pass
time.sleep(0.5)
print("final draws", sc.exports_sync.draws() if True else 0)
try: frida.kill(pid)
except: pass
json.dump(msgs,open("msgs.json","w"))
print("messageboxes:",msgs)
