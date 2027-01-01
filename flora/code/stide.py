"""STIDE with sequences of six calls (plan v1.1). Scores are saved in the format that metrics.py reads."""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import glob,gzip,os,sys,re,numpy as np,pandas as pd
import warnings; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
R=HOME; W=5; GI={}; SV={}; svc=lambda p:'-'.join(p.split('-')[:-2])
def lab(k):
    z=np.load(f'{R}win/{k}.npz'); T=z['X'].shape[1]//W; s=np.arange(T)*W; y=np.zeros(T,int); y[:2]=-1
    if len(z['iv']): a,b=z['iv']-z['t0']; y[(s<b+60)&(s+W>a)]=-1; y[(s<b)&(s+W>a)]=1
    return y
def load(k):
    Y=lab(k); A=[]
    for j,f in enumerate(sorted(glob.glob(f'{R}seq/{k}.node*.gz'))):
        b=gzip.open(f).read(); h=b.index(b'\n'); nc,ns,n=map(int,b[:h].split()); i=h+1; L=[]
        for _ in range(nc+ns): e=b.index(b'\n',i); L.append(b[i:e].decode()); i=e+1
        d=np.frombuffer(b[i:],dtype=[('g','<u8'),('c','<i4'),('b','u1',64)]); assert len(d)==n
        m=np.array([0]+[GI.setdefault(x,len(GI)+1) for x in L[nc:]],np.uint64); g=np.zeros(n,np.uint64)
        for q in range(6): g|=m[((d['g']>>np.uint64(10*q))&np.uint64(1023)).astype(int)]<<np.uint64(10*q)
        pods=[x.split('_')[2] for x in L[:nc]]; u={p:x for x,p in enumerate(sorted(set(pods)))}
        A.append((np.array([SV.setdefault(svc(p),len(SV)) for p in pods])[d['c']],g,np.array([u[p] for p in pods])[d['c']]+100*j,d['b']))
    s,g,c,b=map(np.concatenate,zip(*A)); B=np.unpackbits(b,axis=1,bitorder='little')[:,:len(Y)]; return Y,s,g,c,B
K=[os.path.basename(f)[:-4] for f in sorted(glob.glob(R+'win/*.npz'))]; D={}
for k in K: D[k]=load(k)
print(len(K),'runs',len(GI),'calls',sum(len(v[1]) for v in D.values()),'sequence rows',flush=True)
cat=np.unique(np.concatenate([np.stack([v[1].astype(np.uint64),v[2]],1) for v in D.values()]),axis=0); N=len(cat); IX={}; idx=pd.MultiIndex.from_arrays(cat.T)
for k,(Y,s,g,c,B) in D.items(): IX[k]=(idx.get_indexer(pd.MultiIndex.from_arrays([s.astype(np.uint64),g])),B[:,Y==0].any(1)); assert (IX[k][0]>=0).all()
print(N,'different service-sequence pairs',flush=True)
def score(k,db):
    Y,s,g,c,B=D[k]; m=~db[IX[k][0]]; o=np.zeros((400,len(Y)),np.float32); np.add.at(o,c[m],B[m]); return o.max(0)
def build(ks): d=np.zeros(N,bool); [d.__setitem__(IX[k][0][IX[k][1]],True) for k in ks]; return d
for split,pos in(('exploit',1),('scenario',0)):
    G=sorted({k.split('.')[pos] for k in K}-{'NONE'})
    for gi,g in enumerate(G):
        te=[k for k in K if k.split('.')[pos]==g]; tr=[k for k in K if k not in te]
        if split=='exploit': ho=[k for k in K if '.NONE.' in k and (int(k[-1])+gi)%2==0]; te+=ho; tr=[k for k in tr if k not in ho]
        o={}; h1=[k for k in tr if k[-1]=='1']; h2=[k for k in tr if k[-1]!='1']
        for a,bs,cs in(('stide_half',h1,h2),('stide_all',tr,tr)):
            db=build(bs)
            for k in cs: o[f'tr|{k}|clean|{a}']=score(k,db)
            for k in te: o[f'te|{k}|clean|{a}']=score(k,db)
        np.savez(f'{R}scores/stide{split}.{g}.npz',**o); print(split,g,int(db.sum()),flush=True)
