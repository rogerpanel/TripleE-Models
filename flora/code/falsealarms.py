"""False alarms on the long attack-free recording. Models and thresholds come from the 72 short runs only."""
import sys,os,glob,numpy as np,pandas as pd,warnings; warnings.filterwarnings('ignore')
sys.argv=['x','exploit','9/10','_none']; src=open(os.path.dirname(os.path.abspath(__file__))+'/evalids.py').read().split('for gi,g in enumerate(G):')[0]; exec(src)
from metrics_lib import events_plain
r=np.random.default_rng(0);P=[];Q=[]
for k in Z:
    N,A,_=B[k];t=int(Z[k]['target'])
    if t>=0: P.append(N[t][Y[k]==1])
    ix=np.argwhere(np.repeat((Y[k]==0)[None],len(N),0)); ix=ix[r.permutation(len(ix))[:300]]; Q.append(N[ix[:,0],ix[:,1]])
P=np.concatenate(P);Q=np.concatenate(Q);nc=-3                      # the long recording is scored without the client log
f=RandomForestClassifier(300,min_samples_leaf=2,class_weight='balanced_subsample',n_jobs=2,random_state=0).fit(np.vstack([P,Q])[:,:nc],np.r_[np.ones(len(P)),np.zeros(len(Q))])
S=[(f.predict_proba(B[k][0][:,:,:nc].reshape(-1,P.shape[1]+nc))[:,1].reshape(B[k][0].shape[:2]).max(0),Y[k]==0) for k in Z]; H=sum(o.sum() for _,o in S)*W/3600
c=np.unique(np.concatenate([s[o] for s,o in S])); th=next(t for t in c if sum(events_plain(s,o,t) for s,o in S)/H<=1); print('threshold',th,'forest alarms per hour on short runs',sum(events_plain(s,o,th) for s,o in S)/H)
FA_={k:B[k][1] for k in Z}; del B
L_=[pd.read_pickle(f) for f in sorted(glob.glob(R+'long_node*.pkl')) if os.environ.get('NODE','') in f]; D=pd.concat([d.assign(c=d.c.astype(str),k=d.k.astype(str)) for d in L_]).groupby(['w','c','k'],as_index=False).sum(); KS=set(D.k); print([(int(d.w.min()),int(d.w.max())) for d in L_]); D0=int(D.w.min()); D['w']-=D0; T=int(D.w.max()); D=D[D.w<T]
seen={}
for k_ in Z:
    A=FA_[k_]
    for i,p in enumerate(Z[k_]['pods']): seen[svc(p)]=seen.get(svc(p),0)+(A[i][Y[k_]==0]>0).any(0)
al=np.zeros(T);ru=np.zeros(T);us=np.zeros(T);un=set(KS)-set(VOC);ne=[];early=0;miss=set()
VI={v:i for i,v in enumerate(VOC)}; rs=np.zeros(T)
for c_,d in D.groupby('c'):
    a=int(d.w.min()); b=int(d.w.max())+1; X=np.zeros((b-a,len(VOC)),np.float32); kk=d.k.map(VI).fillna(-1).astype(int).values; m=kk>=0; X[d.w.values[m]-a,kk[m]]+=d.n.values[m]; e=np.zeros(b-a,np.float32); np.add.at(e,d.w.values-a,d.e.values)
    if b-a<62: continue
    L=np.concatenate([np.log1p(X),np.log1p(e)[:,None],(X>0).sum(1)[:,None]],1); mu,sd=L[CAL].mean(0),L[CAL].std(0); s=f.predict_proba(np.clip((L-mu)/np.maximum(sd,.25),-20,20))[:,1]; s[:60]=0
    al[a:b]=np.maximum(al[a:b],s); x=X[:,VOC.index('execve')]>0; e0=bool(x[:60].any()); early+=e0; x[:60]=False; ru[a:b]=np.maximum(ru[a:b],x); rs[a:b]=np.maximum(rs[a:b],x&(not e0)); g_=seen.get(svc(c_)); miss|=({svc(c_)} if g_ is None else set()); u=((X>0)&(g_==0)).sum(1).astype(float) if g_ is not None else np.zeros(b-a); u[:60]=0; us[a:b]=np.maximum(us[a:b],u); ne.append((c_,a*W/3600,(b-a)*W/3600,int(x.sum()),e0))
ok=np.ones(T,bool); print('hours',T*W/3600,'containers',len(ne),'system calls never seen in the short runs',sorted(un)); print('forest false alarms',events_plain(al,ok,th),'per hour',events_plain(al,ok,th)/(T*W/3600)); print('rule false alarms',events_plain(ru,ok,0),'per hour',events_plain(ru,ok,0)/(T*W/3600),'containers with a program start in calibration',early)
print('unseen-call false alarms',events_plain(us,ok,0),'per hour',events_plain(us,ok,0)/(T*W/3600),'services without reference',miss)
print('container hours',round(sum(x[2] for x in ne)),'containers appearing later than 10 min',sum(x[1]>.17 for x in ne)); print([x for x in ne if x[3]][:20])

print('rule as defined (silent for containers with a start in calibration)',events_plain(rs,ok,0),'per hour',events_plain(rs,ok,0)/(T*W/3600))
np.savez(R+'long_scores.npz',forest=al,th=th,rule_all=ru,rule=rs,unseen=us,t0=D0)
for n,z,t in(('forest',al,th),('unseen',us,0)): i=np.where(z>t)[0]; i=i[np.r_[True,np.diff(i)*W>60]]; print(n,[pd.Timestamp((D0+int(q))*W,unit='s').strftime('%d %H:%M:%S') for q in i][:40])
