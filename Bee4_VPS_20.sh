#!/bin/bash
# Bee4 VPS installer. Run on a NEW trusted VPS only. No secret material in this file.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset BEE3 BEE3_STATE CREDENTIALS_DIRECTORY PYTHONPATH PYTHONHOME
die(){ echo "Bee4: $*" >&2; exit 1; }
usage(){
cat <<'HELP'
Run on a clean Debian 12/13 or Ubuntu 20.04/22.04/24.04 systemd host as root.
  bash Bee4_VPS_20.sh replica OLD_HOST [SSH_PORT]  # read-only replica, loopback TLS
  bash Bee4_VPS_20.sh sync OLD_HOST [SSH_PORT]     # update replica with current release
  bash Bee4_VPS_20.sh primary OLD_HOST [SSH_PORT]  # also transfer private publish keys!
  bash Bee4_VPS_20.sh fresh DOMAIN PLAY_SHA256     # separate project, NEW incompatible keys
  bash Bee4_VPS_20.sh report
  bash Bee4_VPS_20.sh live                        # use local Certbot cert, enable public IPv4
  bash Bee4_VPS_20.sh check                       # extract into temporary dir & verify syntax
Check the SSH host key against the original server before accepting it.
Only use primary on a fully trusted replacement. Never publish from two primaries.
HELP
}
mode=${1:-help}
case $mode in
help|-h|--help) usage; exit;;
replica|sync|primary)
 [[ $# -ge 2 && $# -le 3 && $2 =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || die 'Expected source IPv4 or hostname'
 sourcehost=$2; port=${3:-22}
 [[ $port =~ ^[1-9][0-9]{0,4}$ ]] && ((port<=65535)) || die 'Invalid port';;
fresh)
 [[ $# == 3 && $2 =~ ^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}$ && $3 =~ ^[A-Fa-f0-9]{64}$ ]] || die 'fresh DOMAIN PLAY_SHA256';;
live|report|check) ;;
*) usage; exit 2;;
esac
opt=/opt/bee3play
etc=/etc/bee3play
svc=$etc/service
py=$opt/env/bin/python
cli=/usr/local/sbin/bee3play
unit=/etc/systemd/system/bee3play.service
if [[ $mode != check ]];then
 [[ $EUID == 0 && -d /run/systemd/system ]] || die 'Root and a booted systemd host are required'
 exec 9>/run/bee4-setup.lock
 flock -n 9 || die 'Another install is running'
fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cat > "$tmp/admin.py" <<'BEE4_EOF'
import os,sys,base64,json,re,tempfile,urllib.request
from pathlib import Path
from hashlib import sha256
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser,hashes
from cryptography.hazmat.primitives.asymmetric import rsa,ec,padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from trust import check

home=Path(os.environ.get('BEE3','/etc/bee3play'))
private=home/'private'
public=home/'service'
def enc(b): return base64.b64encode(b).decode()
def pub(k): return enc(k.public_key().public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo))
def oaep(): return padding.OAEP(padding.MGF1(hashes.SHA1()),hashes.SHA256(),None)
def atomic(path,b):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(b)
        f.flush()
        os.fsync(f.fileno())
        os.chmod(f.name,0o640)
        os.replace(f.name,path)
def storage():
    # systemd passes only this credential to the service, never private/sign or private/wrap.
    d=Path(os.environ.get("CREDENTIALS_DIRECTORY") or private)
    k=(d/'storage').read_bytes()
    check(len(k)==32)
    return AESGCM(k)
def protect(record,key):
    import secrets
    iv=secrets.token_bytes(12)
    record['sealed']=enc(iv+storage().encrypt(iv,key,record['digest'].encode()))
def recover(record):
    data=base64.b64decode(record['sealed'],validate=True)
    return storage().decrypt(data[:12],data[12:],record['digest'].encode())
def migrate():
    import secrets
    import fcntl
    with (private/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        files=[public/f for f in ('latest','latest4') if (public/f).is_file()]
        if not (private/'storage').exists():
            check(all('sealed' not in json.loads(p.read_bytes()) for p in files))
            atomic(private/'storage',secrets.token_bytes(32))
            os.chmod(private/'storage',0o600)
        for p in files:
            r=json.loads(p.read_bytes())
            if 'key' in r:
                check(p.name=='latest')
                key=base64.b64decode(r.pop('key'),validate=True)
                check(len(key)==32)
                protect(r,key)
                check(recover(r)==key)
                atomic(p,json.dumps(r).encode())
            check(len(recover(r))==(64 if p.name=='latest4' else 32))
def init(signer,url='https://time.beeplusv2ray.com:9444'):
    signer=signer.replace(':','').lower()
    check(re.fullmatch('[a-f0-9]{64}',signer) and re.fullmatch(r'https://[A-Za-z0-9.-]+(:[0-9]{1,5})?',url))
    check(signer!='862d6df64f0023b827c8f6b65b8af46326cdec076a97293c9fb7eca653e2ba4b')
    private.mkdir(mode=0o700,parents=True)
    public.mkdir(exist_ok=True)
    wrap=rsa.generate_private_key(65537,3072)
    sign=ec.generate_private_key(ec.SECP256R1())
    for name,key in [('wrap',wrap),('sign',sign)]:
        with (private/name).open('xb') as f:
            f.write(key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
    migrate()
    atomic(public/'signer',signer.encode())
    atomic(home/'bee3.properties',f'url={url}\nwrap={pub(wrap)}\nsign={pub(sign)}\n'.encode())
def load(name): return ser.load_pem_private_key((private/name).read_bytes(),None)
def publish(path):
    import fcntl
    with (private/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        check(Path(path).stat().st_size<12000000)
        fmt,v,w,iv,data=Path(path).read_text('ascii').splitlines()
        check(fmt in ('BEE3','BEE4') and re.fullmatch(r'[1-9][0-9]{0,7}(\.[0-9]{1,8}){1,3}',v))
        v4=fmt=='BEE4'
        target=public/('latest4' if v4 else 'latest')
        if v4 and not target.exists() and (public/'latest').exists():
            previous=json.loads((public/'latest').read_bytes())['version']
            check(tuple(map(int,v.split('.')))>tuple(map(int,previous.split('.'))))
        if target.exists():
            old=json.loads(target.read_bytes())['version']
            check(tuple(map(int,v.split('.')))>tuple(map(int,old.split('.'))))
        wrapped,nonce,cipher=[base64.b64decode(s,validate=True) for s in (w,iv,data)]
        key=load('wrap').decrypt(wrapped,oaep())
        check(len(key)==(64 if v4 else 32) and len(nonce)==12 and len(cipher)<=8388624)
        aad=(('Bee4/' if v4 else 'Bee3/')+'dev.dev7.bee/'+v).encode()
        inner=AESGCM(key[:32]).decrypt(nonce,cipher,aad)
        if v4:
            clear=AESGCM(key[32:]).decrypt(inner[:12],inner[12:],('Bee4/inner/dev.dev7.bee/'+v).encode())
            check(json.loads(clear.decode('utf-8'))['Version']==v)
        else:
            check(64<=len(base64.b64decode(inner,validate=True)) and len(inner)<=8388608)
        digest=sha256(nonce+cipher).hexdigest()
        sig=load('sign').sign(aad+b'/'+digest.encode(),ec.ECDSA(hashes.SHA256()))
        record=dict(version=v,digest=digest,signature=enc(sig),blob=enc(nonce+cipher))
        protect(record,key)
        check(recover(record)==key)
        atomic(target,json.dumps(record).encode())
        print(v,digest)
def review_roots():
    # Stage only. A network response alone never adds a new trust anchor.
    with urllib.request.urlopen('https://android.googleapis.com/attestation/root',timeout=15) as f:
        batch=json.load(f)
    check(isinstance(batch,list) and 0<len(batch)<=32)
    certs=[x509.load_pem_x509_certificate(v.encode()) for v in batch]
    for c in certs:
        check(c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        # Legacy parser: recognize only the exact Google PQC root whose DER
        # was independently verified with cryptography 50 and is already trusted.
        # Neither the OID nor a subject-name match alone authorizes a key.
        pinned="186b2e7eeb8d5b6a644fb6cf26d03ffed25c803da1fb7791d798dac390c4ae28"
        if c.fingerprint(hashes.SHA256()).hex()==pinned:
            active=x509.load_pem_x509_certificates((public/'roots.pem').read_bytes())
            check(any(x.public_bytes(ser.Encoding.DER)==c.public_bytes(ser.Encoding.DER) for x in active))
        else:
            c.verify_directly_issued_by(c)
    candidate=b''.join(c.public_bytes(ser.Encoding.PEM) for c in certs)
    def prints(data):
        return sorted(c.fingerprint(hashes.SHA256()).hex() for c in x509.load_pem_x509_certificates(data))
    if prints(candidate)!=prints((public/'roots.pem').read_bytes()):
        atomic(private/'roots.pending',candidate)
        print("Review Android root rotation. No trust changes applied.",prints(candidate),file=sys.stderr)
        print("Candidate bundle SHA256",sha256(candidate).hexdigest(),file=sys.stderr)
    elif (private/'roots.pending').exists():
        (private/'roots.pending').unlink()
    else:
        print("Bee4 roots match")
def approve_roots(digest):
    p=private/'roots.pending'
    data=p.read_bytes()
    check(sha256(data).hexdigest()==digest)
    check(x509.load_pem_x509_certificates(data))
    atomic(private/'roots.previous',(public/'roots.pem').read_bytes())
    atomic(public/'roots.pem',data)
    p.unlink()
def refresh():
    def get(name):
        with urllib.request.urlopen('https://android.googleapis.com/attestation/'+name,timeout=15) as f:
            return json.load(f)
    status=get('status')
    check(isinstance(status['entries'],dict))
    if not (public/'roots.pem').exists():
        roots=get('root')
        check(isinstance(roots,list) and roots)
        pem=b''.join(x509.load_pem_x509_certificate(r.encode()).public_bytes(ser.Encoding.PEM) for r in roots)
        atomic(public/'roots.pem',pem)
    atomic(public/'status.json',json.dumps(status).encode())
    try:review_roots()
    except Exception as e:print('Root review unavailable:',type(e).__name__,file=sys.stderr)
if __name__=='__main__':
    os.umask(0o077)
    {'review-roots':review_roots,'approve-roots':approve_roots,'migrate':migrate,'init':init,'publish':publish,'refresh':refresh}[sys.argv[1]](*sys.argv[2:])
BEE4_EOF
cat > "$tmp/gateway.py" <<'BEE4_EOF'
import os,time,json,base64,sqlite3,secrets,logging
from contextlib import closing
from pathlib import Path
from hashlib import sha256
from fastapi import FastAPI,Request,HTTPException,Response
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from starlette.concurrency import run_in_threadpool
from admin import public,enc,oaep,recover
from trust import check,chain_check,mark,stage

app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
if str(public)=="/etc/bee3play/service":
    check(bool(os.environ.get("CREDENTIALS_DIRECTORY")))
    # Fail startup if systemd cannot supply the key that opens either release.
    for name,size in [('latest',32),('latest4',64)]:
        if (public/name).exists():
            check(len(recover(json.loads((public/name).read_bytes())))==size)
db=Path(os.environ.get("BEE3_STATE","/var/lib/bee3play"))/'db'
with closing(sqlite3.connect(db)) as c:
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS challenges(n TEXT PRIMARY KEY, expires INTEGER, digest TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS expiry ON challenges(expires);
    """)

# Bounded in-memory token buckets, one uvicorn worker and direct TLS.
from collections import OrderedDict
from threading import Lock,BoundedSemaphore
from functools import lru_cache
import ipaddress, asyncio
buckets=OrderedDict()
gate=Lock()
slots=BoundedSemaphore(12)
# Shared across v3/v4. A burst of challenges must not exhaust the key budget.
LIMITS={"challenge":(10,120),"key":(10,120),"read":(40,300)}
def request_kind(path):
    clean=path.rstrip('/')
    if clean in ('/v3/key','/v4/key'):return 'key'
    if clean in ('/v3/challenge','/v4/challenge'):return 'challenge'
    return 'read'

def permit(addr,kind):
    ip=ipaddress.ip_address(addr)
    if ip.version==6 and ip.ipv4_mapped:ip=ip.ipv4_mapped
    key=(str(ip if ip.version==4 else ipaddress.ip_network((ip,64),strict=False)),kind)
    rate,burst=LIMITS[kind]
    with gate:
        now=time.monotonic()
        tokens,last=buckets.pop(key,(burst,now))
        tokens=min(burst,tokens+(now-last)*rate)
        allowed=tokens>=1
        buckets[key]=(tokens-int(allowed),now)
        if len(buckets)>16384: buckets.popitem(last=False)
        return allowed

@app.middleware("http")
async def limit(request:Request,call_next):
    if request.client:
        kind=request_kind(request.url.path)
        if not permit(request.client.host,kind):
            return Response(status_code=429,headers={"Retry-After":"3","Cache-Control":"no-store"})
    if request.method=='POST':
        length=request.headers.get('content-length','')
        if not length.isdigit() or len(length)>5 or int(length)>49152:
            logging.warning("Bee3 denied stage=body-size")
            return Response(status_code=413)
    response=await call_next(request)
    if request.url.path in ('/v3/key','/v3/challenge','/v4/key','/v4/challenge') and response.status_code>=400:
        logging.warning('Bee3 %s HTTP %d',request.url.path,response.status_code)
    if response.status_code in (429,503) and 'retry-after' not in response.headers:
        response.headers['Retry-After']='3'
    response.headers['Cache-Control']='no-store'
    return response

@lru_cache(maxsize=2)
def read_release(path,inode,modified):
    r=json.loads(path.read_bytes())
    r['blob']=base64.b64decode(r['blob'],validate=True)
    return r

def latest(v4):
    try:
        path=public/('latest4' if v4 else 'latest')
        st=path.stat()
        return read_release(path,st.st_ino,st.st_mtime_ns)
    except FileNotFoundError: raise HTTPException(503,headers={"Retry-After":"120"})

@app.get('/v3/health')
def health():
    return dict(published_v4=(public/'latest4').exists(),published=(public/'latest').exists(),
        status_fresh=(public/'status.json').exists() and time.time()-(public/'status.json').stat().st_mtime<86400)

@app.get('/v3/latest')
@app.get('/v4/latest')
def manifest(request:Request):
    v4=request.url.path.startswith('/v4/')
    mark('release-read')
    r=latest(v4)
    return {k:r[k] for k in ('version','digest','signature')}

@app.get('/v3/blob/{digest}')
@app.get('/v4/blob/{digest}')
def blob(digest:str,request:Request):
    v4=request.url.path.startswith('/v4/')
    mark('release-read')
    r=latest(v4)
    if digest!=r['digest']: raise HTTPException(404)
    return Response(r['blob'],media_type="application/octet-stream")

@app.get('/v3/challenge')
@app.get('/v4/challenge')
def challenge(request:Request):
    v4=request.url.path.startswith('/v4/')
    digest=latest(v4)["digest"]
    n=enc(secrets.token_bytes(32))
    with closing(sqlite3.connect(db)) as c, c:
        c.execute('delete from challenges where expires<=?',(time.time(),))
        if c.execute('select count(*) from challenges').fetchone()[0]>=4096: raise HTTPException(429)
        c.execute('insert into challenges values(?,?,?)',(n,int(time.time())+120,digest))
    return dict(nonce=n,time=int(time.time()),digest=digest)

def unwrap(q,v4):
    mark('request-fields')
    check(isinstance(q,dict))
    n=q['nonce']
    chain=q['chain']
    check(type(chain)==list and 2<=len(chain)<=8)
    check(isinstance(n,str) and len(n)==44 and isinstance(q['digest'],str))
    with closing(sqlite3.connect(db)) as c,c:
        mark('challenge-expired-or-replayed')
        check(c.execute('delete from challenges where n=? and expires>? and digest=?',
                         (n,time.time(),q['digest'])).rowcount==1)
    mark('release-read')
    r=latest(v4)
    mark('release-changed')
    check(q['digest']==r['digest'])
    mark('attestation-input')
    pub=chain_check(chain,public,(public/'signer').read_text().strip(),
                    base64.b64decode(n,validate=True),143 if v4 else 142)
    message=(('Bee4/request/' if v4 else 'Bee3/request/')+n+'/'+r['digest']).encode()
    mark('proof-signature')
    pub.verify(base64.b64decode(q['proof'],validate=True),message,padding.PKCS1v15(),hashes.SHA256())
    mark('release-changed')
    check(latest(v4)['digest']==q['digest'])
    mark('key-wrap')
    return dict(wrapped=enc(pub.encrypt(recover(r),oaep())))

def process(q,v4):
    mark('request')
    try:
        result=unwrap(q,v4)
    except Exception as e:
        logging.warning('Bee3 denied stage=%s class=%s',stage.get(),type(e).__name__)
        status={'openssl-9-depth-0':425,'status-freshness':503,'release-changed':409}.get(stage.get(),403)
        if status==503: raise HTTPException(503,headers={"Retry-After":"120"}) from None
        raise HTTPException(status) from None
    logging.info('Bee3 key issued')
    return result

# Keep the original cap of 12 crypto jobs. Queue at most 24 more for 0.6s.
# Never block the ASGI loop or acquire a thread token while waiting.
waiting=BoundedSemaphore(24)
async def reserve():
    if slots.acquire(False):return True
    if not waiting.acquire(False):return False
    try:
        until=time.monotonic()+0.6
        while time.monotonic()<until:
            await asyncio.sleep(0.025)
            if slots.acquire(False):return True
        return False
    finally:
        waiting.release()

@app.post('/v3/key')
@app.post('/v4/key')
async def release(request:Request):
    try:
        q=await request.json()
    except Exception:
        logging.warning('Bee3 denied stage=json')
        raise HTTPException(400)
    if not await reserve(): raise HTTPException(503,headers={"Retry-After":"2"})
    try:
        return await run_in_threadpool(process,q,request.url.path.startswith("/v4/"))
    finally:
        slots.release()
BEE4_EOF
cat > "$tmp/trust.py" <<'BEE4_EOF'
"""Strict subset of Android KeyDescription. Fail closed on unknown chain topology."""
import subprocess, tempfile, time, json, hashlib, base64
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

from contextvars import ContextVar
stage=ContextVar("bee3_stage",default="input")
def mark(name):
    stage.set(name)

def check(ok):
    if not ok:
        raise ValueError('rejected')

def fields(b):
    pos=0
    while pos<len(b):
        tag=b[pos]
        pos+=1
        if tag==191:
            n=0
            while True:
                x=b[pos]
                pos+=1
                n=n*128+(x&127)
                check(n<65536)
                if x<128: break
            tag=256+n
        length=b[pos]
        pos+=1
        if length>=128:
            k=length-128
            check(1<=k<=4)
            length=int.from_bytes(b[pos:pos+k],'big')
            pos+=k
        check(pos+length<=len(b))
        yield tag,b[pos:pos+length]
        pos+=length

def one(b,tag):
    (item,)=fields(b)
    return val(item,tag)

def val(item,tag):
    check(item[0]==tag)
    return item[1]

def explicit(b,n):
    (value,)=[v for t,v in fields(b) if t==256+n]
    return value

def android(raw,nonce,signer,minimum=142):
    mark('attestation-der')
    a,sec,k,level,ch,uid,soft,hard=fields(one(raw,48))
    mark('hardware-level')
    check(val(sec,10) in (b'\1',b'\2') and val(level,10) in (b'\1',b'\2'))
    mark('attested-nonce')
    check(val(ch,4)==nonce)
    hw=val(hard,48)
    mark('boot-record')
    root=list(fields(one(explicit(hw,704),48)))
    mark('device-locked')
    check(val(root[1],1)==b'\xff')
    mark('verified-boot')
    check(val(root[2],10)==b'\0')
    mark('key-origin')
    check(one(explicit(hw,702),2)==b'\0') # generated in hardware
    mark('app-record')
    app=one(explicit(val(soft,48),709),4)
    mark('app-packages')
    pkgs,digests=fields(one(app,48))
    pkg=one(val(pkgs,49),48)
    name,version=fields(pkg)
    mark('package-name')
    check(val(name,4)==b'dev.dev7.bee')
    mark('minimum-play-version')
    check(int.from_bytes(val(version,2),'big',signed=True)>=minimum)
    mark('apk-signer-sha256')
    check(signer!='862d6df64f0023b827c8f6b65b8af46326cdec076a97293c9fb7eca653e2ba4b' and one(val(digests,49),4)==bytes.fromhex(signer))

def chain_check(chain,trust,signer,nonce,minimum=142):
    check(2<=len(chain)<=8)
    mark('certificate-decode')
    certs=[x509.load_der_x509_certificate(base64.b64decode(c,validate=True)) for c in chain]
    mark('rsa-key')
    pub=certs[0].public_key()
    check(isinstance(pub,rsa.RSAPublicKey) and pub.key_size==2048 and pub.public_numbers().e==65537)
    mark('status-freshness')
    status=trust/'status.json'
    check(0<=time.time()-status.stat().st_mtime<86400)
    blocked=json.loads(status.read_bytes())['entries']
    check(isinstance(blocked,dict))
    mark('trusted-roots')
    roots=trust/'roots.pem'
    trusted=x509.load_pem_x509_certificates(roots.read_bytes())
    check(trusted)
    # Use a local anchor only. Some devices send a different issuance
    # of the same root key, or omit the trust anchor entirely.
    def spki(cert):
        return cert.public_key().public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo)
    mark('root-anchor')
    last=certs[-1]
    check(format(last.serial_number,'x') not in blocked)
    for anchor in trusted:
        if last.subject==anchor.subject and spki(last)==spki(anchor):
            certs[-1]=anchor
            break
    else:
        for anchor in trusted:
            if last.issuer!=anchor.subject: continue
            try:
                last.verify_directly_issued_by(anchor)
            except Exception:
                continue
            certs.append(anchor)
            break
        else:
            raise ValueError('untrusted root')
    oid=x509.ObjectIdentifier('1.3.6.1.4.1.11129.2.1.17')
    for i,c in enumerate(certs):
        mark('revocation')
        check(format(c.serial_number,'x') not in blocked)
        if i:
            mark('intermediate-attestation')
            check(all(ext.oid!=oid for ext in c.extensions))
            mark('issuer-signature')
            certs[i-1].verify_directly_issued_by(c)
    mark('openssl-path')
    with tempfile.TemporaryDirectory() as d:
        cmd=['openssl','verify','-trusted',str(roots)]
        if len(certs)>2:
            mid=Path(d)/'mid.pem'
            mid.write_bytes(b''.join(c.public_bytes(ser.Encoding.PEM) for c in certs[1:-1]))
            cmd+=['-untrusted',str(mid)]
        result=subprocess.run(cmd,input=certs[0].public_bytes(ser.Encoding.PEM),
                       stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=4)
        if result.returncode and b'error 9 at 0 depth' in result.stderr:
            # Retry a short clock race at real system time. Never disable date checks.
            delay=certs[0].not_valid_before_utc.timestamp()-time.time()
            if -1 <= delay <= 2:
                time.sleep(max(0,delay)+0.1)
                result=subprocess.run(cmd,input=certs[0].public_bytes(ser.Encoding.PEM),
                    stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=4)
        if result.returncode:
            import re
            code=re.search(rb'error ([0-9]{1,4}) at ([0-9]{1,2}) depth',result.stderr)
            if code: mark('openssl-'+code[1].decode()+'-depth-'+code[2].decode())
            raise ValueError("invalid path")
    mark('leaf-attestation')
    raw=certs[0].extensions.get_extension_for_oid(oid).value.value
    android(raw,nonce,signer,minimum)
    return pub
BEE4_EOF
cat > "$tmp/bee4_deadlines.py" <<'BEE4_EOF'
import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol
if uvicorn.__version__ != '0.39.0':
    raise RuntimeError("Bee4 timeout profile requires Uvicorn 0.39.0")

class BoundedHTTP(H11Protocol):
    timer=None
    def arm(self,seconds):
        if self.timer is not None:
            self.timer.cancel()
        self.timer=self.loop.call_later(seconds,self.expire)
    def connection_made(self,transport):
        super().connection_made(transport)
        self.arm(15)
    def data_received(self,data):
        old=self.cycle
        super().data_received(data)
        if self.cycle is not old:
            self.arm(60)
    def on_response_complete(self):
        old=self.cycle
        super().on_response_complete()
        self.arm(60 if self.cycle is not old else 15)
    def expire(self):
        if self.transport.is_closing():
            kind='closing'
        elif not self.cycle:
            kind='first-header'
        elif self.cycle.response_complete:
            kind='idle-or-next-header'
        else:
            kind='unfinished'
        self.logger.warning("Bee4Timeout %s",kind)
        self.transport.abort()
    def connection_lost(self,exc):
        if self.timer is not None:
            self.timer.cancel()
        super().connection_lost(exc)

if __name__=='__main__':
    uvicorn.run('gateway:app',host=__import__('os').environ.get('BEE_BIND','127.0.0.1'),port=9444,http=BoundedHTTP,
        ssl_keyfile='/etc/bee3play/service/privkey.pem',
        ssl_certfile='/etc/bee3play/service/fullchain.pem',
        ws='none',proxy_headers=False,access_log=False,limit_concurrency=384,
        timeout_keep_alive=2,timeout_graceful_shutdown=15)
BEE4_EOF
cat > "$tmp/cli" <<'BEE4_EOF'
#!/bin/bash
set -eu
unset BEE3 BEE3_STATE CREDENTIALS_DIRECTORY PYTHONPATH PYTHONHOME
if [[ ${1:-} == publish && $(cat /etc/bee3play/role) == replica ]];then
 echo "This replica uses sync. Publish on the original VPS." >&2; exit 1
fi
exec /opt/bee3play/env/bin/python -B /opt/bee3play/admin.py "$@"
BEE4_EOF
cat > "$tmp/unit" <<'BEE4_EOF'
[Unit]
Description=Bee Plus Stable V4
After=network.target
[Service]
User=bee3play
Group=bee3play
WorkingDirectory=/opt/bee3play
EnvironmentFile=/etc/bee3play/bind
LoadCredential=storage:/etc/bee3play/private/storage
ExecStart=/opt/bee3play/env/bin/python -B /opt/bee3play/bee4_deadlines.py
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/bee3play
InaccessiblePaths=/etc/bee3play/private
Restart=on-failure
RestartSec=5
LimitNOFILE=8192
[Install]
WantedBy=multi-user.target
BEE4_EOF
cat > "$tmp/hook" <<'BEE4_EOF'
#!/bin/bash
set -euo pipefail
d=/etc/bee3play
host=$(cat "$d/domain")
cert=/etc/letsencrypt/live/$host
[[ ${RENEWED_LINEAGE:-$cert} == "$cert" ]] || exit 0
[[ $(cat "$d/bind") == BEE_BIND=0.0.0.0 || ${1:-} == activate ]] || exit 0
openssl x509 -in "$cert/fullchain.pem" -checkend 3600 -noout
openssl verify -purpose sslserver -verify_hostname "$host" -untrusted "$cert/fullchain.pem" "$cert/fullchain.pem"
a=$(openssl x509 -in "$cert/fullchain.pem" -noout -pubkey)
b=$(openssl pkey -in "$cert/privkey.pem" -pubout)
[[ -n $a && $a == "$b" ]] || exit 1
for n in fullchain.pem privkey.pem;do
 install -o root -g bee3play -m640 "$cert/$n" "$d/service/$n.new"
 mv -f "$d/service/$n.new" "$d/service/$n"
done
if [[ ${1:-} != activate ]];then systemctl try-restart bee3play;fi
BEE4_EOF
cat > "$tmp/send.py" <<'BEE4_EOF'
# Executed over authenticated SSH on the current server. Read-only.
import sys,os,base64,json
from pathlib import Path
if not sys.stdout.isatty() and os.geteuid()==0:
    sys.path.insert(0,'/opt/bee3play')
    from admin import home,public,private,recover,enc
    files=['bee3.properties','service/signer','service/roots.pem']
    if sys.argv[1]=='primary':files+=['private/wrap','private/sign']
    obj={n:enc((home/n).read_bytes()) for n in files}
    for name in ['latest4','latest']:
        if name=='latest' and not (public/name).exists():continue
        r=json.loads((public/name).read_bytes())
        obj[name]=[r,enc(recover(r))]
    print(json.dumps(obj,separators=(',',':')))
else:sys.exit('Use the installer from the destination VPS.')
BEE4_EOF
cat > "$tmp/receive.py" <<'BEE4_EOF'
import os,sys,json,base64,re,secrets
from hashlib import sha256
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from admin import home,public,private,protect,recover,atomic,pub
def require(ok):
    if not ok:raise ValueError('Snapshot mismatch. Check source, version and signer.')
def dec(s):return base64.b64decode(s,validate=True)
def version(v):
    require(re.fullmatch(r'[1-9][0-9]{0,7}(\.[0-9]{1,8}){1,3}',v))
    return tuple(map(int,v.split('.')))
def main():
    mode=sys.argv[1]
    packet=sys.stdin.buffer.read(30000001)
    require(0<len(packet)<=30000000)
    data=json.loads(packet)
    props=dec(data['bee3.properties'])
    info=dict(v.split('=',1) for v in props.decode('ascii').splitlines() if v)
    require(re.fullmatch(r'https://[a-zA-Z0-9.-]+:9444',info['url']))
    key=ser.load_der_public_key(dec(info['sign']))
    signer=dec(data['service/signer']).strip()
    require(re.fullmatch(b'[0-9a-f]{64}',signer))
    roots=dec(data['service/roots.pem'])
    require(x509.load_pem_x509_certificates(roots))
    require('latest4' in data)
    if mode=='sync':
        require((home/'bee3.properties').read_bytes()==props and (public/'signer').read_bytes().strip()==signer)
        require((public/'roots.pem').read_bytes()==roots)
    else:
        require(not (private/'storage').exists())
    if mode=='primary':
        for name in ['sign','wrap']:
            require(pub(ser.load_pem_private_key(dec(data['private/'+name]),None))==info[name])
    records={}
    for n in ('latest','latest4'):
        if n not in data:continue
        r,k=data[n]; k=dec(k)
        v=r['version']; vnum=version(v)
        raw=dec(r['blob']); digest=sha256(raw).hexdigest()
        v4=n=='latest4'
        require(len(k)==(64 if v4 else 32) and digest==r['digest'])
        aad=(('Bee4/' if v4 else 'Bee3/')+'dev.dev7.bee/'+v).encode()
        key.verify(dec(r['signature']),aad+b'/'+digest.encode(),ec.ECDSA(hashes.SHA256()))
        plain=AESGCM(k[:32]).decrypt(raw[:12],raw[12:],aad)
        if v4:
            payload=AESGCM(k[32:]).decrypt(plain[:12],plain[12:],('Bee4/inner/dev.dev7.bee/'+v).encode())
            require(json.loads(payload)['Version']==v)
        if (public/n).exists():
            old=json.loads((public/n).read_bytes())
            require(vnum>version(old['version']) or (v==old['version'] and old['digest']==digest))
        records[n]=({a:r[a] for a in ('version','digest','signature','blob')},k)
    if mode!='sync':
        atomic(private/'storage',secrets.token_bytes(32))
        if mode=='primary':
            for n in ['sign','wrap']:atomic(private/n,dec(data['private/'+n]))
        atomic(home/'bee3.properties',props)
        atomic(public/'signer',signer)
        atomic(public/'roots.pem',roots)
    for r,k in records.values():
        protect(r,k)
        require(recover(r)==k)
    for n,(r,k) in records.items():atomic(public/n,json.dumps(r).encode())
    print('Verified V4',records['latest4'][0]['version'],'at',info['url'])
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except Exception as e:sys.exit('Import stopped: '+type(e).__name__+'. Check SSH, signer, published V4 and pinned roots.')
BEE4_EOF
cat > "$tmp/refresh.timer" <<'BEE4_EOF'
[Timer]
OnBootSec=5min
OnUnitActiveSec=2h
[Install]
WantedBy=timers.target
BEE4_EOF
cat > "$tmp/refresh.service" <<'BEE4_EOF'
[Unit]
Description=Refresh Android attestation status
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/bee3play refresh
BEE4_EOF
cat > "$tmp/SHA256SUMS" <<'BEE4_EOF'
db91411055be6f7b9de88c3b3cda99a04064057667000c788dab35c74efca9b3  admin.py
ed74a7daf6b4d26b254564c4864e7427070875279cf17e30dfea3e83500d70e7  gateway.py
4c6959d70660b42b223900a4b9f55856d262363109369ea10fe8adae1865480f  trust.py
56448aa993df15649b661f1eef6c4030f5df6c8d74b15576e1b99d5e5b1369d7  bee4_deadlines.py
5ee0e535406f7a63df6a46488bb299c9352e79f6f84499fcbf83790b1c8f30f1  cli
ad7d59a5eb64f7c8f83d6053e0a27bf489c2c90855f6c963d2ac5f627a085df3  unit
009584bc1399b5351642e702bdaba910be46d61455c4bbc600ba8416065d5c77  hook
ce804360aa6d836b3c5aec75222afa29e70f27f5e94c1b889ec5e2b355ddda2e  send.py
17ce4732ce0a2badaa1ccbbbb11f1cea1fac70ce46c1d5276b0c7dfc09eea249  receive.py
6c63dafbfe3b9de4cbd99a421fa6249e2435ad4a1c4215d5b4e33ce14af2d1c9  refresh.timer
ecda6b32dbb952fb6917f2d4e844cee3a4b8215af837d0253db23063addfb785  refresh.service
BEE4_EOF
(cd "$tmp"; sha256sum -c --quiet SHA256SUMS)
if [[ $mode == check ]];then
 python3 -m compileall -q "$tmp"
 bash -n "$tmp/cli"; bash -n "$tmp/hook"
 echo 'Bee4 files verified'; exit
fi
if [[ -n ${sourcehost:-} ]]; then
 python3 - "$sourcehost" <<'VALIDATE'
import sys,socket,ipaddress,subprocess
try:
    addresses={item[4][0] for item in socket.getaddrinfo(sys.argv[1],None)}
except socket.gaierror:
    sys.exit('Source address could not be resolved')
import json,shutil
here=set()
try:
    here={a['local'] for dev in json.loads(subprocess.check_output(['ip','-j','addr','show'],stderr=subprocess.DEVNULL)) for a in dev.get('addr_info',[]) if 'local' in a}
except (OSError,ValueError,subprocess.CalledProcessError):
    try:here=set(subprocess.check_output(['hostname','-I'],text=True,stderr=subprocess.DEVNULL).split())
    except (OSError,subprocess.CalledProcessError):print('Check source IP manually: interface list unavailable',file=sys.stderr)
if any(x in here or ipaddress.ip_address(x).is_loopback or ipaddress.ip_address(x).is_unspecified for x in addresses):
    sys.exit('Source is this VPS. Enter the original Bee3Play server IP, not the new VPS.')
VALIDATE
fi
hook=/etc/letsencrypt/renewal-hooks/deploy/bee3play-tls
probe(){
 local host body
 host=$(cat "$etc/domain") || return 1
 local args=(--noproxy '*' -fsS --max-time 6 --resolve "$host:9444:127.0.0.1")
 if grep -qx BEE_BIND=127.0.0.1 "$etc/bind";then args+=(--cacert "$svc/fullchain.pem"); fi
 body=$(curl "${args[@]}" "https://$host:9444/v3/health") || return 1
 echo "$body"
 python3 -c 'import json,sys; s=json.load(sys.stdin);sys.exit(not (s["status_fresh"] and (s["published_v4"] or sys.argv[1]=="fresh")))' "$(cat "$etc/role")" <<< "$body" || return 1
 if [[ -s $svc/latest4 ]];then
 curl "${args[@]}" "https://$host:9444/v4/latest" | python3 -c 'import sys,json; r=json.load(sys.stdin); s=json.load(open("/etc/bee3play/service/latest4"));sys.exit(1) if any(s[k]!=r[k] for k in ("version","digest","signature")) else print("V4 OK",r["version"],r["digest"])' || return 1
 curl "${args[@]}" "https://$host:9444/v4/challenge" | python3 -c 'import sys,json; q=json.load(sys.stdin);s=json.load(open("/etc/bee3play/service/latest4"));sys.exit(1) if q.get("digest")!=s["digest"] or len(q.get("nonce",""))!=44 else print("V4 challenge OK")' || return 1
 fi
}
wait_ready(){
 for n in {1..15};do sleep 1; if probe;then return 0;fi;done
 journalctl -u bee3play -n 10 --no-pager
 return 1
}
pull(){
 local dest=$1 type=$2
 ssh -T -p "$port" -o StrictHostKeyChecking=ask -o ForwardAgent=no -o ClearAllForwardings=yes -o ConnectTimeout=15 -o ServerAliveInterval=20 -o ServerAliveCountMax=3 "root@$sourcehost" "/opt/bee3play/env/bin/python -IB - $type" < "$tmp/send.py" |
 BEE3="$dest" "$py" -B "$tmp/receive.py" "$type"
}
if [[ $mode == report || $mode == sync || $mode == live ]];then
 [[ -s $etc/role && -f $etc/bind && -f $etc/domain && -x $py ]] || die 'Use these commands on a node made by this installer'
 if [[ $mode == sync ]];then
   [[ $(cat "$etc/role") == replica ]] || die 'Only replicas can sync'
   pull "$etc" sync
 elif [[ $mode == live ]];then
   [[ -s $svc/latest4 ]] || die 'Publish a V4 release first'
   probe
   cp -p "$svc/fullchain.pem" "$svc/privkey.pem" "$etc/bind" "$tmp/"
   rollback_tls(){
     cp -p "$tmp/fullchain.pem" "$tmp/privkey.pem" "$svc/"
     cp -p "$tmp/bind" "$etc/bind"
     systemctl restart bee3play || true
   }
   if ! bash "$hook" activate || ! echo BEE_BIND=0.0.0.0 > "$etc/bind" || ! systemctl restart bee3play || ! wait_ready;then
     rollback_tls; die 'Activation failed. Check local Certbot certificate and service.'
   fi
 fi
 echo "Role $(cat "$etc/role") / $(cat "$etc/bind")"
 systemctl is-active bee3play bee3play-refresh.timer
 openssl x509 -in "$svc/fullchain.pem" -noout -enddate
 systemctl show bee3play -p MemoryCurrent -p MainPID
 printf 'Established: '; ss -Htn state established '( sport = :9444 )' | wc -l
 journalctl -u bee3play --since '10 minutes ago' --no-pager -o cat | awk '/Exceeded concurrency limit/{c++} /Bee4Timeout closing/{t++} /HTTP 503/{s++} END{print "10 min: concurrency",c+0,"closing",t+0,"logged 503",s+0}'
 probe
 exit
fi
. /etc/os-release
case "$ID:$VERSION_ID" in debian:12|debian:13|ubuntu:20.04|ubuntu:22.04|ubuntu:24.04) ;; *) die 'Use Debian 12/13 or Ubuntu 20.04/22.04/24.04';; esac
for item in "$etc" "$cli" "$unit" "$unit.d" "$hook" /etc/systemd/system/bee3play-refresh.{service,timer} /var/lib/bee3play; do
 [[ ! -e $item && ! -L $item ]] || die "Existing installation or conflict: $item. No overwrite."
done
if [[ -e $opt || -L $opt ]];then [[ ! -L $opt && -f $opt/.preparing ]] || die 'Existing /opt/bee3play';fi
if systemctl cat bee3play.service >/dev/null 2>&1;then die 'Existing service';fi
if id bee3play >/dev/null 2>&1 && [[ ! -f $opt/.preparing ]];then die 'Existing user bee3play';fi
umask 022
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-venv openssl ca-certificates curl iproute2 openssh-client
[[ -z $(ss -Hltn 'sport = :9444') ]] || die 'Port 9444 already occupied'
install -d -m755 "$opt"
touch "$opt/.preparing"
umask 022
if [[ $ID:$VERSION_ID == ubuntu:20.04 ]]; then
 echo "Focal compatibility mode. Use only a trusted, patched test host."
 python3 -m venv "$tmp/bootstrap"
 "$tmp/bootstrap/bin/python" -m pip install --only-binary=:all: --disable-pip-version-check 'pip==24.3.1'
 "$tmp/bootstrap/bin/python" -m pip install --only-binary=:all: --disable-pip-version-check 'uv==0.9.18'
 export UV_PYTHON_INSTALL_DIR="$opt/runtime" UV_CACHE_DIR="$tmp/uv-cache"
 install -d -m755 "$UV_PYTHON_INSTALL_DIR"
 if [[ ! -x "$py" ]];then
   "$tmp/bootstrap/bin/uv" venv --no-config --managed-python --python 3.12 --seed --link-mode copy "$opt/env"
 fi
 unset UV_PYTHON_INSTALL_DIR UV_CACHE_DIR
 "$py" -c 'import sys; assert sys.version_info[:2]==(3,12)'
else
 python3 -m venv "$opt/env"
fi
systemd_version=$(systemctl --version | awk 'NR==1{print $2}')
[[ $systemd_version =~ ^[0-9]+$ ]] || die 'Cannot detect systemd'
if ((systemd_version<247));then
 python3 - "$tmp/unit" <<'UNITFIX'
from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
old='LoadCredential=storage:/etc/bee3play/private/storage'
assert s.count(old)==1
p.write_text(s.replace(old,"""Environment=CREDENTIALS_DIRECTORY=/run/bee4-runtime
ExecStartPre=+/usr/bin/install -d -m 0750 -o root -g bee3play /run/bee4-runtime
ExecStartPre=+/usr/bin/install -m 0440 -o root -g bee3play /etc/bee3play/private/storage /run/bee4-runtime/storage
ExecStopPost=+/usr/bin/rm -f /run/bee4-runtime/storage"""))
UNITFIX
fi
"$py" -m pip install --only-binary=:all: --disable-pip-version-check 'cryptography==46.0.7' 'fastapi==0.128.8' 'uvicorn==0.39.0' 'h11==0.16.0'
"$py" -m pip check
install -m644 "$tmp"/{admin,trust,gateway,bee4_deadlines}.py "$opt/"
(cd "$opt"; "$py" -B -c 'import bee4_deadlines,admin,trust')
umask 077
if ! id bee3play >/dev/null 2>&1;then useradd --system --user-group --home-dir /var/lib/bee3play --shell /usr/sbin/nologin --no-create-home bee3play;fi
runuser -u bee3play -- "$py" -IB -c 'import sys;sys.path.insert(0,"/opt/bee3play");import bee4_deadlines,admin,trust,fastapi'
stage=$(mktemp -d /etc/.bee4.XXXXXXXX)
trap 'rm -rf -- "$tmp" "$stage"' EXIT
install -d -m2750 -o root -g bee3play "$stage/service"
if [[ $mode == fresh ]];then
 BEE3="$stage" "$py" -B "$opt/admin.py" init "$3" "https://$2:9444"
else
 install -d -m700 "$stage/private"
 pull "$stage" "$mode"
fi
BEE3="$stage" "$py" -B "$opt/admin.py" refresh
host=$(sed -n 's|^url=https://\([a-zA-Z0-9.-]*\):9444$|\1|p' "$stage/bee3.properties")
[[ -n $host && $host != -* ]] || die 'Invalid origin domain'
echo "$host" > "$stage/domain"
echo "$mode" > "$stage/role"
echo BEE_BIND=127.0.0.1 > "$stage/bind"
openssl req -x509 -newkey rsa:2048 -nodes -days 14 -subj "/CN=Bee4 local test" -addext "subjectAltName=DNS:$host" -keyout "$stage/service/privkey.pem" -out "$stage/service/fullchain.pem" 2>"$tmp/openssl.log" || { cat "$tmp/openssl.log";exit 1; }
chown root:bee3play "$stage" "$stage/service" "$stage/service/"*
chmod 750 "$stage"; chmod 2750 "$stage/service"; chmod 640 "$stage/service/"*; chmod 600 "$stage/private/"*
install -d -m700 -o bee3play -g bee3play /var/lib/bee3play
install -d -m755 /usr/local/sbin
install -m755 "$tmp/cli" "$cli"
(umask 022; mkdir -p "$(dirname "$hook")")
install -m750 "$tmp/hook" "$hook"
install -m644 "$tmp/unit" "$unit"
install -m644 "$tmp/refresh.service" /etc/systemd/system/bee3play-refresh.service
install -m644 "$tmp/refresh.timer" /etc/systemd/system/bee3play-refresh.timer
mv -T "$stage" "$etc"
trap 'rm -rf -- "$tmp"' EXIT
rm -f "$opt/.preparing"
systemctl daemon-reload
systemctl enable --now bee3play-refresh.timer bee3play.service
wait_ready || die 'Check journalctl -u bee3play. No DNS changes.'
echo "Local test on 127.0.0.1:9444 only. Test certificate expires in 14 days."
echo "Before live mode install a valid certificate for $host under /etc/letsencrypt/live/$host/."
if [[ $mode == fresh ]];then echo "New keys. Use $etc/bee3.properties in both new Android projects.";fi
