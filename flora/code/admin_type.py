"""Exploratory: does a forest that has seen some administrative commands still find unseen exploits, and does it stay silent on other commands?"""
import sys,os,glob,time,numpy as np,pandas as pd,warnings; warnings.filterwarnings('ignore')
sys.argv=['x','exploit','9/10','_none']; src=open(os.path.dirname(os.path.abspath(__file__))+'/evalids.py').read().split('for gi,g in enumerate(G):')[0]; exec(src)
from metrics_lib import events_plain
nc=-3; B={k:v[0][:,:,:nc] for k,v in B.items()}
D=pd.read_pickle(R+'long_node1.pkl'); D=D[D.c=='nginx-thrift-577d987f6b-vrr4v']; a=int(D.w.min()); T=int(D.w.max())-a+1; X=np.zeros((T,len(VOC)),np.float32); e=np.zeros(T,np.float32)
kk=D.k.astype(str).map({v:i for i,v in enumerate(VOC)}).fillna(-1).astype(int).values; m=kk>=0; np.add.at(X,(D.w.values[m]-a,kk[m]),D.n.values[m]); np.add.at(e,D.w.values-a,D.e.values)
L=np.concatenate([np.log1p(X),np.log1p(e)[:,None],(X>0).sum(1)[:,None]],1); L=np.clip((L-L[CAL].mean(0))/np.maximum(L[CAL].std(0),.25),-20,20)
cmd=[tuple(int(v) for v in l.split(';')) for l in open(glob.glob(R+'train_meta/*commands*')[0]) if ';' in l]
x=np.where(X[:,VOC.index('execve')]>0)[0]; x=x[x>=60]; EP=np.split(x,np.where(np.diff(x)*W>60)[0]+1); print('sequence start in system calls minus documented start (s)',[(int(q[0])+a)*W-c[0] for q,c in zip(EP,cmd)],len(EP),len(cmd),flush=True)
EP=[np.arange(q[0],q[-1]+1) for q in EP]; quiet=np.ones(T,bool); quiet[:60]=False
for q in EP: quiet[q[0]-2:q[-1]+14]=False
res=[]
for gi,g in enumerate(G):
    te=[k for k in Z if fold[k]==g]; tr=[k for k in Z if fold[k]!=g and not (fold[k]=='NONE' and (int(k[-1])+gi)%2==0)]; r=np.random.default_rng(gi);P=[];Q=[]
    for k in tr:
        N=B[k];t=int(Z[k]['target'])
        if t>=0: P.append(N[t][Y[k]==1])
        ix=np.argwhere(np.repeat((Y[k]==0)[None],len(N),0)); ix=ix[r.permutation(len(ix))[:300]]; Q.append(N[ix[:,0],ix[:,1]])
    P=np.concatenate(P);Q=np.concatenate(Q); H=sum((Y[k]==0).sum() for k in tr)*W/3600
    for mode,seen in((f'type{t}',[i for i in range(8) if i%3!=t]) for t in range(3)):
        q=np.concatenate([Q]+[L[EP[i]] for i in seen]); f=RandomForestClassifier(300,min_samples_leaf=2,class_weight='balanced_subsample',n_jobs=4,random_state=gi).fit(np.vstack([P,q]),np.r_[np.ones(len(P)),np.zeros(len(q))])
        al=tr+te; Xs=np.concatenate([B[k].reshape(-1,B[k].shape[2]) for k in al]); s=f.predict_proba(Xs)[:,1]; S={};i=0
        for k in al: n_=B[k].shape[0]*B[k].shape[1]; S[k]=s[i:i+n_].reshape(B[k].shape[:2]).max(0); i+=n_
        c=np.unique(np.concatenate([S[k][Y[k]==0] for k in tr])); lo,hi=0,len(c)-1
        while lo<hi:
            j=(lo+hi)//2
            if sum(events_plain(S[k],Y[k]==0,c[j]) for k in tr)/H<=1: hi=j
            else: lo=j+1
        th=c[lo]; z=f.predict_proba(L)[:,1]
        res.append((g,mode,float(th),sum(bool((S[k][Y[k]==1]>th).any()) for k in te),[i for i in range(8) if i not in seen and (z[EP[i]]>th).any()],events_plain(z,quiet,th),sum(events_plain(S[k],Y[k]==0,th) for k in te))); print(res[-1],time.strftime('%T'),flush=True)
