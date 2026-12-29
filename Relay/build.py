import os, tempfile, subprocess
from pathlib import Path
output = Path(__file__).resolve().with_name("Relay.dll")
if not __debug__:
    raise RuntimeError("Run Python without -O")
work = tempfile.TemporaryDirectory()
original = os.getcwd()
os.chdir(work.name)
import ctypes as c,random
r=random.Random(987)
lines=[]
def op(o,x,y):
 global n
 n+=1
 lines.append(f' %v{n} = {o} i64 {x}, {y}')
 return f'%v{n}'
def add(x,y):
 if r.randrange(2):return op('add',op('xor',x,y),op('shl',op('and',x,y),1))
 return op('sub',op('shl',op('or',x,y),1),op('xor',x,y))
def neg(x):return add(op('xor',x,-1),1)
def mix(x):
 k=r.getrandbits(64)
 j=r.getrandbits(64)|1
 z=op('mul',add(x,k),j)
 t=r.randint(1,63)
 z=op('or',op('shl',z,t),op('lshr',z,64-t))
 z=op('or',op('lshr',z,t),op('shl',z,64-t))
 return add(op('mul',z,pow(j,-1,2**64)),(-k)%2**64)
def eq(x,k):
 z=op('xor',x,k)
 return add(op('lshr',op('or',z,neg(z)),63),-1)
def mask(x,m):
 k=r.getrandbits(64)
 return op('xor',op('and',op('xor',x,k),m),k&m)
names=['R%02d'%i for i in range(12)]
cases=[(2,0,0),(0,1,1),(3,1,0),(1,0,0),(0,0,0),(2,1,1),(1,1,0),(3,0,1),(2,1,0),(0,1,0),(3,0,0),(1,0,1)]
emit=lines.append
n=0
for w in range(2):
 for h in range(4):
  emit(f'define internal i64 @h{w}_{h}(i64 %s,i64 %t,i64 %e) noinline uwtable {{')
  s,t,e='%s','%t','%e'
  if h==0:z=add(add(s,t),e)
  if h==1:z=op('xor',op('or',op('shl',s,5),op('lshr',s,11)),add(t,e))
  if h==2:z=add(op('mul',s,3),neg(op('xor',t,e)))
  if h==3:z=add(op('xor',s,op('mul',e,257)),op('lshr',t,2))
  emit(f' ret i64 {mix(mask(z,65535))}\n}}')
 order=[2,0,3,1] if w else [1,3,0,2]
 emit(f'@tab{w} = internal constant [4 x ptr] ['+', '.join(f'ptr @h{w}_{i}' for i in order)+']')
 emit(f'''define internal i64 @run{w}(i64 %x,i64 %y,i64 %p,i64 %q,i64 %flag) noinline uwtable {{
entry:
 br label %loop
loop:
 %i = phi i64 [ {16 if w else 0}, %entry ], [ %next, %loop ]
 %s = phi i64 [ %p, %entry ], [ %new, %loop ]
 %t = phi i64 [ %q, %entry ], [ %total, %loop ]
 %count = phi i64 [ 0, %entry ], [ %cnt, %loop ]''')
 j=op('sub',16,'%i') if w else '%i'
 sh=op('shl',j,1)
 e=mask(op('lshr','%x',sh),3)
 d=mask(op('lshr','%y',op('sub',30,sh)),3)
 idx=mask(op('xor',add(e,'%s'),op('lshr','%t',3)),3)
 # order inverse mapping: [2,0,3,1] or [1,3,0,2]
 slot=op('xor',op('or',op('shl',mask(idx,1),1),op('lshr',idx,1)),1 if w else 2)
 event=add(op('shl',d,2),e)
 emit(f''' %cell = getelementptr [4 x ptr], ptr @tab{w}, i64 0, i64 {slot}
 %fn = load ptr, ptr %cell
 %new = call i64 %fn(i64 %s,i64 %t,i64 {event})''')
 amt=add(add('%t','%new'),d)
 emit(f' %total = and i64 {amt}, 65535')
 carry=op('lshr',amt,16)
 emit(f''' %cnt = add i64 %count, {carry}
 %next = {'sub' if w else 'add'} i64 %i, 1
 %done = icmp eq i64 %next, {0 if w else 16}
 br i1 %done, label %end, label %loop
end:''')
 gate=op('and',eq(mask(op('xor','%x','%y'),65535),[0x37ad,0x91c6][w]),'%flag')
 out=op('or',op('shl',add('%cnt',gate),32),op('or',op('shl','%total',16),'%new'))
 emit(f' ret i64 {mix(out)}\n}}')
for name,(k,w,f) in zip(names,cases):
 emit(f'define i64 @{name}(i32 %a,i32 %b) uwtable {{\n %x = zext i32 %a to i64\n %y = zext i32 %b to i64')
 p=mix(mask(add('%x', [17,103,4099,32771][k]),65535))
 q=mix(mask(op('xor','%y',[9,63,1025,8191][k]),65535))
 emit(f' %result = call i64 @run{w}(i64 %x,i64 %y,i64 {p},i64 {q},i64 {f})\n ret i64 %result\n}}')
lib=c.CDLL('libLLVM-19.so')
P,S,I=c.c_void_p,c.c_char_p,c.c_int
def call(name,ret,*args):
 f=getattr(lib,'LLVM'+name);f.restype=ret;f.argtypes=[t for t,v in args];return f(*(v for t,v in args))
for x in ['TargetInfo','Target','TargetMC','AsmPrinter']:call('InitializeX86'+x,None)
ctx=call('ContextCreate',P)
ir='\n'.join(lines).encode()
buf=call('CreateMemoryBufferWithMemoryRangeCopy',P,(S,ir),(c.c_size_t,len(ir)),(S,b'test'))
m=P();err=S();target=P()
assert not call('ParseIRInContext',I,(P,ctx),(P,buf),(P,c.byref(m)),(P,c.byref(err))),err.value
triple=b'x86_64-pc-windows-msvc'
call('SetTarget',None,(P,m),(S,triple))
assert not call('GetTargetFromTriple',I,(S,triple),(P,c.byref(target)),(P,c.byref(err))),err.value
tm=call('CreateTargetMachine',P,(P,target),(S,triple),(S,b'generic'),(S,b''),(I,0),(I,0),(I,0))
assert not call('TargetMachineEmitToFile',I,(P,tm),(P,m),(S,b'i.obj'),(I,1),(P,c.byref(err))),err.value
open('i.def','w').write('EXPORTS\n'+'\n'.join(names)+'\n')
subprocess.run(["ld","-mi386pep","--dll","-e","0","-s","--no-insert-timestamp",
                "-o","Relay.dll","i.obj","i.def"],check=True)
data = Path("Relay.dll").read_bytes()
os.chdir(original)
work.cleanup()
output.write_bytes(data)
print(output)
