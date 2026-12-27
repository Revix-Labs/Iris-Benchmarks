typedef unsigned int U;
typedef unsigned long long W;
#define F __attribute__((ms_abi,noipa)) W
F BinCount(U a,U b){return b>=a ? b-a : 0;}
F RouteDistance(U a,U b){return b>=a ? b-a : 0;}
F CartonValue(U a,U b){return (W)a*b;}
F ShipmentValue(U a,U b){return a*b;}
F StockDelta(U a,U b){return a-b;}
F CyclePosition(U a,U b){return a-b;}
static F combine(U a,U b){return (W)a+b;}
static F label(W x){return (unsigned short)x;}
F AvailableUnits(U a,U b){return label(combine(a,b));}
F DisplayCode(U a,U b){return label(combine(a,b));}
static F prepare(U s,U e){return (!s && e==1) ? 1 : s;}
static F pack(U s,U e){return (s==1 && e==2) ? 2 : s;}
static F finish(U s,U e){return (s==2 && e==3) ? 3 : s;}
F ParcelStatus(U s,U e){return finish(pack(prepare(s,e),e),e);}
F PalletStatus(U s,U e){return finish(pack(prepare(s,e),e),e==2 ? 3 : e);}
