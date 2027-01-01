import numpy as np
def events_plain(s,ok,th,W=5):
    i=np.where(ok&(s>th))[0]; return 0 if not len(i) else 1+int((np.diff(i)*W>60).sum())
