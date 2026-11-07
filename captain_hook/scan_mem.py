import frida, sys, time, json, os

exe = os.path.abspath("CaptainHook.exe")
SCRIPT = r"""
function scanAll(){
  var hits=[];
  var pats=['44 48 7b','44 00 48 00 7b 00','66 6c 61 67','66 00 6c 00 61 00 67 00']; // DH{ , D H { , flag
  var ranges = Process.enumerateRanges('r--').concat(Process.enumerateRanges('rw-'));
  ranges.forEach(function(r){
    pats.forEach(function(p){
      try{
        Memory.scanSync(r.base, r.size, p).forEach(function(m){
          var s='';
          try{
            var bytes = Memory.readByteArray(m.address, 120);
            var u8 = new Uint8Array(bytes);
            for(var i=0;i<u8.length;i++){ var c=u8[i]; if(c==0) continue; if(c>=0x20&&c<0x7f) s+=String.fromCharCode(c); }
          }catch(e){}
          hits.push({addr:m.address.toString(), pat:p, ctx:s});
        });
      }catch(e){}
    });
  });
  return hits;
}
rpc.exports = { scan: scanAll };
"""
exe_pid = frida.spawn([exe])
s = frida.attach(exe_pid)
sc = s.create_script(SCRIPT); sc.load()
frida.resume(exe_pid)
seen=set(); out=[]
for i in range(40):
    time.sleep(0.25)
    try:
        for h in sc.exports_sync.scan():
            k=h['ctx']
            if k not in seen:
                seen.add(k); out.append(h); print("HIT", h['pat'], repr(h['ctx']))
    except Exception as e:
        print("scan err", e); break
try: frida.kill(exe_pid)
except: pass
json.dump(out, open("mem_hits.json","w"))
print("total unique hits:", len(out))
