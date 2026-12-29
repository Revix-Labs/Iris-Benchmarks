typedef unsigned int U;
typedef unsigned long long W;
typedef W (__attribute__((ms_abi)) *fn)(U,U);
W test(fn f,U a,U b){return f(a,b);}
