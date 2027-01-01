import sys,numpy as np,os,json
from multiprocessing import Pool
sys.path.insert(0,os.path.dirname(__file__)); from prep import *
def one(k):
    o=f'{R}win/{".".join(k)}.npz'
    if os.path.exists(o): return
    d,iv,cl,_=run(k); t0=int(d.t.min()); T=int((d.t.max()-t0+1)//W); d=d[d.t<t0+T*W]
    d['w']=(d.t-t0)//1; pods=sorted(d.c.unique()); V=sorted(d.k.unique()); n=int(d.w.max())+1
    X=np.zeros((len(pods),n,len(V)),np.int32); E=np.zeros((len(pods),n),np.int32)
    pi,vi={p:i for i,p in enumerate(pods)},{v:i for i,v in enumerate(V)}; a,b,c=d.c.map(pi).values,d.w.values,d.k.map(vi).values
    np.add.at(X,(a,b,c),d.n.values.astype(np.int32)); np.add.at(E,(a,b),d.e.values.astype(np.int32))
    C=np.zeros((n,3),np.float32)                                    # requests that ended, failures, summed duration, per second of completion
    e=(cl.t.values+cl.duration.values/1000-t0).astype(int); m=(e>=0)&(e<n); np.add.at(C,(e[m],0),1); np.add.at(C,(e[m],1),(~cl.success.astype(str).eq('True').values[m]).astype(float)); np.add.at(C,(e[m],2),cl.duration.values[m])
    node=d.groupby('c').node.first().reindex(pods).astype(int).values
    np.savez_compressed(o,X=X,E=E,V=np.array(V),pods=np.array(pods),node=node,C=C,t0=t0,iv=np.array(iv[:2]) if iv else np.zeros(0),target=pods.index(iv[2]) if iv and iv[2] in pi else -1)
    return k,len(pods),n,iv and (round(iv[0]-t0,1),round(iv[1]-t0,1)),(iv[2] in pi) if iv else None,int(cl.t.min()-t0) if len(cl) else None,len(cl)
if __name__=='__main__':
    os.makedirs(R+'win',exist_ok=True); K=[k for k in keys() if all(glob.glob(f'{R}cnt/{".".join(k)}.node{n}*.gz') for n in '12')]
    with Pool(3) as p:
        for r in p.imap(one,K): r and print(*r,flush=True)
