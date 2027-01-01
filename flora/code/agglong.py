"""Sum the per-second counts of one node of the long recording to 5 s windows. usage: agglong.py node1"""
import os; HOME=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
import glob,os,sys,pandas as pd
R=HOME; W=5; PD={}; KS={}; n_=sys.argv[1]
def rd(g):
    for d in pd.read_csv(g,sep=' ',names=['t','c','k','n','e'],chunksize=4_000_000,compression=None,dtype={'t':'int64','n':'int32','e':'int32','c':'category','k':'category'}):
        d=d[d.c.astype(str).str.startswith('k8s_')&~d.c.astype(str).str.startswith('k8s_POD')]; m={c:PD.setdefault(c.split('_')[2],len(PD)) for c in d.c.cat.categories if c.startswith('k8s_') and not c.startswith('k8s_POD')}; q={k:KS.setdefault(k,len(KS)) for k in d.k.cat.categories}
        yield pd.DataFrame(dict(w=(d.t//W).astype('int32').values,c=d.c.astype(str).map(m).astype('int32').values,k=d.k.astype(str).map(q).astype('int16').values,n=d.n.values,e=d.e.values)).groupby(['w','c','k'],as_index=False).sum()
D=pd.concat([x for g in sorted(glob.glob(R+f'cnt_train/*{n_}*')) if os.path.getsize(g) for x in rd(g)]).groupby(['w','c','k'],as_index=False).sum()
D['c']=D.c.map({v:k for k,v in PD.items()}).astype('category'); D['k']=D.k.map({v:k for k,v in KS.items()}).astype('category'); D.to_pickle(R+f'long_{n_}.pkl')
