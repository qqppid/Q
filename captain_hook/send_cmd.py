import frida, sys, time, json, os, ctypes
from ctypes import wintypes
exe=os.path.abspath("CaptainHook.exe")
SCRIPT=r"""
var lines=[];
rpc.exports={ dump:function(){var r=lines; lines=[]; return r; } };
Interceptor.attach(Module.findExportByName('gdiplus.dll','GdipDrawLineI'),{onEnter:function(a){
  lines.push([a[2].toInt32(),a[3].toInt32(),a[4].toInt32(),a[5].toInt32()]);}});
Interceptor.attach(Module.findExportByName('user32.dll','MessageBoxW'),{onEnter:function(a){
  send({mb:a[1].isNull()?'<null>':a[1].readUtf16String(), cap:a[2].isNull()?'<null>':a[2].readUtf16String()});}});
"""
def on_msg(m,d):
    if m['type']=='send' and 'mb' in m['payload']: print("MESSAGEBOX", repr(m['payload']))
pid=frida.spawn([exe]); s=frida.attach(pid); sc=s.create_script(SCRIPT); sc.on('message',on_msg); sc.load(); frida.resume(pid)
u=ctypes.windll.user32; u.FindWindowW.restype=wintypes.HWND
time.sleep(2); hwnd=0
for _ in range(20):
    hwnd=u.FindWindowW(None,"CaptainHook")
    if hwnd: break
    time.sleep(0.3)
print("hwnd",hwnd)
WM_COMMAND=0x111
sc.exports_sync.dump()  # clear
# send WM_COMMAND id 104 a few ways
for wparam in (104, 104|(0<<16)):
    u.SendMessageW(wintypes.HWND(hwnd), WM_COMMAND, wparam, 0)
time.sleep(0.3)
d1=sc.exports_sync.dump(); print("after WM_COMMAND(104): draws", len(d1))
# also PostMessage then pump
u.PostMessageW(wintypes.HWND(hwnd), WM_COMMAND, 104, 0)
time.sleep(0.3)
d2=sc.exports_sync.dump(); print("after PostMessage: draws", len(d2))
# read window title now
buf=ctypes.create_unicode_buffer(512); u.GetWindowTextW(wintypes.HWND(hwnd),buf,512)
print("title now:", repr(buf.value))
json.dump({"d1":d1,"d2":d2,"title":buf.value}, open("cmd_result.json","w"))
time.sleep(0.5)
try: frida.kill(pid)
except: pass
print("done")
