"""Figures on ablation and calibration of the forest, from abl*.log, saved scores and prob.npz of the second data set. usage: calib.py LIDDS_FOLDER OUT"""
import sys,os,glob,json,numpy as np
H=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'; L=sys.argv[1]+'/'; O=sys.argv[2]+'/'; sys.argv=['x','exploit']; sys.path.insert(0,H+'code')
from metrics import OUT,wil
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
plt.rcParams.update({'pdf.fonttype':42,'font.family':'DejaVu Sans','font.size':7.5,'axes.spines.top':False,'axes.spines.right':False,'axes.edgecolor':'#888','text.color':'#222'})
C1,C2,C3='#2a6fc4','#c8641b','#777777'
def tab(fs):
    r=[json.loads(l) for f in fs for l in open(f) if l[0]=='{']; o={}
    for x in r: a=o.setdefault(x['var'],[0,0,0,0,0]); a[0]+=x['found'];a[1]+=x['n'];a[2]+=x['fa'];a[3]+=x['h'];a[4]+=1
    return o
A=tab(sorted(glob.glob(H+'abl[01].log'))); B=tab([L+'abl.log'])
import pickle; o=[v for k,v in pickle.load(open(L+'out_drop.pkl','rb')).items() if k[1:]==('clean','forest')]; B['no program start']=[sum(x[q] for x in o) for q in('h30','n','fa','h')]+[len(o)]      # calls set to zero before all features are computed, as in the first data set
N=[('all','All features'),('no client','Without client log'),('no failed','Without failed calls'),('no variety','Without number of different calls'),('no program start','Without program-start calls'),('only program start','Only program-start calls'),('only failed+variety','Only failed and number of different calls'),('only client','Only client log')]
print('first',{k:(v[0],v[1],round(v[2]/v[3],2),v[4]) for k,v in A.items()}); print('second',{k:(v[0],v[1],round(v[2]/v[3],2),v[4]) for k,v in B.items()})
f,ax=plt.subplots(1,2,figsize=(6.6,2.7),sharey=True)
for a,T,c,t in((ax[0],A,C1,'(a) Microservice data set'),(ax[1],B,C2,'(b) LID-DS 2021')):
    for i,(k,n) in enumerate(N):
        if k not in T: a.text(2,i,'not available',va='center',color='#777'); continue
        h,m,fa,hr,_=T[k]; a.barh(i,100*h/m,height=.62,color=c); a.text(100*h/m+2,i,f'{h}/{m}, {fa/hr:.2f} per h',va='center')
    a.set_xlim(0,172); a.set_xticks([0,25,50,75,100]); a.set_xlabel('Attacks found (%)',x=.29); a.set_title(t,loc='left',fontsize=8); a.set_yticks(range(len(N)),[n for _,n in N]); a.tick_params(length=2)
ax[0].invert_yaxis(); f.tight_layout(); f.savefig(O+'Figure_3.pdf'); f.savefig('/tmp/f3.png',dpi=150)
D=OUT['clean','forest']; p1=np.concatenate([r['s'][r['y']>=0] for r in D.values()]); y1=np.concatenate([r['y'][r['y']>=0] for r in D.values()])
z=np.load(L+'prob.npz'); S=[k[2:] for k in z.files if k[0]=='p']; p2=np.concatenate([z['p_'+s] for s in S]); y2=np.concatenate([z['y_'+s] for s in S])
def rel(p,y):
    b=np.minimum((p*10).astype(int),9); r=[(p[b==i].mean(),y[b==i].mean(),(b==i).sum(),y[b==i].sum()) for i in range(10) if (b==i).any()]; return r,sum(n*abs(a-q) for a,q,n,_ in r)/len(p)
ls=np.load(H+'long_scores.npz'); al=ls['forest']; ru=np.where(ls['rule_all']>0)[0]; ev=np.split(ru,np.where(np.diff(ru)*5>60)[0]+1); cm=np.array([al[max(0,e[0]-1):e[-1]+2].max() for e in ev])
f,ax=plt.subplots(1,2,figsize=(6.6,2.75)); a=ax[0]; a.plot([0,1],[0,1],color='#bbb',lw=1)
for p,y,c,m,n in((p1,y1,C1,'o','Microservice'),(p2,y2,C2,'s','LID-DS 2021')):
    r,e=rel(p,y); hi=p>=.5; print(n,'windows',len(p),'attack',int(y.sum()),'ECE',round(e,4),'Brier',round(((p-y)**2).mean(),4),'P>=.5:',int(y[hi].sum()),'of',int(hi.sum()),'attack windows with P>=.5',round((p[y==1]>=.5).mean(),3)); [print('   ',*(round(float(v),3) for v in q)) for q in r]
    x=[q[0] for q in r]; v=[q[1] for q in r]; e_=np.array([wil(q[3],q[2]) for q in r]); a.errorbar(x,v,yerr=np.clip([np.array(v)-e_[:,0],e_[:,1]-np.array(v)],0,None),color=c,marker=m,ms=4,lw=1.3,elinewidth=.7,label=f'{n} (ECE {e:.3f})')
a.set_xlabel('Probability of an attack given by the forest'); a.set_ylabel('Share of attack windows'); a.legend(frameon=False,loc='lower right',bbox_to_anchor=(1.02,.0),fontsize=6.5); a.set_title('(a) Calibration',loc='left',fontsize=8); a.set_xlim(-.02,1.02); a.set_ylim(-.02,1.05)
a=ax[1]; rng=np.random.default_rng(0); at=np.array([r['s'][r['y']==1].max() for r in D.values() if 'hit' in r]); q=np.array([r['s'][r['y']==0].max() for r in D.values()]); print('attack max',np.percentile(at,[0,25,50,75,100]).round(2),'commands',cm.round(2),'quiet run max',np.percentile(q,[0,50,95,100]).round(2),'long quiet',np.sort(np.delete(al,np.concatenate([np.arange(e[0]-2,e[-1]+3) for e in ev])))[-3:].round(3),'threshold',float(ls['th']))
for i,(v,c,m) in enumerate(((at,C1,'o'),(cm,C2,'s'),(q,C3,'^'))): a.scatter(v,i+rng.uniform(-.2,.2,len(v)),s=13,color=c,marker=m,alpha=.75,lw=0)
a.set_yticks([0,1,2],[f'Attacks\n({len(at)})',f'Operator\ncommands ({len(cm)})',f'Highest quiet\nwindow of a run ({len(q)})']); a.invert_yaxis(); a.set_xlim(-.02,1.02); a.set_xlabel('Highest probability given by the forest'); a.set_title('(b) Microservice data set, by event',loc='left',fontsize=8)
f.tight_layout(); f.savefig(O+'Figure_4.pdf'); f.savefig('/tmp/f4.png',dpi=150)
