"""Clock offset between client log and system calls, estimated by cross-correlation of 1 s activity (no labels used)."""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import numpy as np,glob,sys
for f in sorted(glob.glob(HOME+'win/*.npz'))[int(sys.argv[1])::int(sys.argv[2])]:
    z=np.load(f)
    if z["C"].sum()==0: continue
    V=z['V'].tolist(); i=[k for k,p in enumerate(z['pods']) if p.startswith('nginx-thrift')]; c=z['C'][:,0].astype(float); n=len(c); out=[]
    for s in ('writev',):
        if s not in V: continue
        a=np.log1p(z['X'][i].sum(0)[:,V.index(s)].astype(float)); R=[]
        A=a; B=np.log1p(c); L=np.arange(-900,901)
        for l in L:
            x=A[max(0,l):n+min(0,l)]; y=B[max(0,-l):n-max(0,l)]; R.append(np.corrcoef(x,y)[0,1])
        R=np.array(R); j=int(np.nanargmax(R)); far=np.abs(L-L[j])>20; out.append(f"{s}:{L[j]} r={R[j]:.2f} next={np.nanmax(R[far]):.2f}")
    print(f.split('/')[-1][:-4],*out,flush=True)
