import ctypes as c,random
r=random.Random(987)
names='BinCount RouteDistance CartonValue ShipmentValue StockDelta CyclePosition AvailableUnits DisplayCode ParcelStatus PalletStatus'.split()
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
for i,name in enumerate(names):
 n=0
 lines.extend([f'define i64 @{name}(i32 %a,i32 %b) uwtable {{',' %x = zext i32 %a to i64',' %y = zext i32 %b to i64'])
 a,b=mix('%x'),mix('%y')
 if i<2:
  d=mix(add(b,neg(a)))
  v=op('and',d,op('xor',op('ashr',d,63),-1))
 elif i<4:
  k=r.getrandbits(64)
  v=add(op('mul',add(a,k),b),neg(op('mul',k,b)))
  if i==3:v=mask(mix(v),4294967295)
 elif i<6:v=mask(mix(add(a,neg(b))),4294967295)
 elif i<8:v=mask(mix(add(a,b)),65535)
 else:
  v=a
  for s in range(3):
   e=b
   if i==9 and s==2:e=add(b,op('and',eq(b,2),1))
   v=mix(add(v,op('and',op('and',eq(v,s),eq(e,s+1)),1)))
 lines.extend([f' ret i64 {mix(v)}','}'])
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
