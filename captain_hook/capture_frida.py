import frida, sys, time, json, subprocess, os

SCRIPT = r"""
var seen = {};
function hook(name){
  var p = Module.findExportByName('gdiplus.dll', name);
  if(!p){ send({err:'no '+name}); return; }
  Interceptor.attach(p, { onEnter: function(a){
    send({f:name, x1:a[2].toInt32(), y1:a[3].toInt32(), x2:a[4].toInt32(), y2:a[5].toInt32()});
  }});
}
hook('GdipDrawLineI');
"""

exe = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "CaptainHook.exe")
lines = []
def on_msg(m, data):
    if m['type'] == 'send':
        p = m['payload']
        if 'x1' in p: lines.append([p['x1'], p['y1'], p['x2'], p['y2']])
        else: print("MSG", p)
    else:
        print("ERR", m)

pid = frida.spawn([exe])
session = frida.attach(pid)
scr = session.create_script(SCRIPT)
scr.on('message', on_msg)
scr.load()
frida.resume(pid)
time.sleep(6)
try:
    frida.kill(pid)
except Exception:
    pass
json.dump(lines, open("lines.json", "w"))
print("captured", len(lines), "line segments")
if lines:
    xs = [v for t in lines for v in (t[0], t[2])]
    ys = [v for t in lines for v in (t[1], t[3])]
    print("x range", min(xs), max(xs), "y range", min(ys), max(ys))
