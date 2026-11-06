import sys, os
sys.path.insert(0,'.')
from cipher import ARIA
flag=b"DH{this_is_a_much_longer_sample_flag_for_test!!}"  # 48 bytes, 3 blocks
key=os.urandom(16)
aria_3=ARIA(key,3); eks=aria_3.ek
out=sys.stdout
def menu():
    out.write('1. Encrypt with 3-round ARIA\n2. Encrypt with Any-round ARIA\n3. Flag\n4. Exit\n'); out.flush()
while True:
    menu(); out.write('> '); out.flush()
    line=sys.stdin.readline()
    if not line: break
    i=int(line)
    if i==1:
        out.write('plaintext(hex)> '); out.flush()
        msg=bytes.fromhex(sys.stdin.readline().strip())
        out.write('ciphertext(hex)> '+aria_3.encrypt(msg).hex()+'\n'); out.flush()
    elif i==2:
        out.write('eks[3](hex)> '); out.flush()
        e3=bytes.fromhex(sys.stdin.readline().strip())
        if e3==eks[3]:
            out.write('round(1~16)> '); out.flush()
            r=int(sys.stdin.readline())
            out.write('plaintext(hex)> '); out.flush()
            msg=bytes.fromhex(sys.stdin.readline().strip())
            out.write('ciphertext(hex)> '+ARIA(key,r).encrypt(msg).hex()+'\n'); out.flush()
        else:
            out.write('To use this feature, obtain `eks[3]` first\n'); out.flush()
    elif i==3:
        out.write('encrypted_flag(hex)> '+aria_3.encrypt(flag).hex()+'\n'); out.flush()
    else: break
