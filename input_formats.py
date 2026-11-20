"""Explicit extraction only: never fetch a URL or execute an HTTP request."""
import json,re
from urllib.parse import parse_qsl,urlsplit
MAX_FIELDS=64
MAX_DEPTH=8
MAX_CHARS=20000
SENSITIVE={'authorization','cookie','set-cookie','proxy-authorization','x-api-key'}

def extract(mode,content,skipped=None):
    if skipped is None:skipped=[]
    if not isinstance(content,str) or not content.strip():raise ValueError('Content must not be blank / المدخل فارغ')
    if len(content)>MAX_CHARS:raise ValueError('Input exceeds 20000 characters')
    fields=[]
    def add(k,v):
        if len(fields)>=MAX_FIELDS:raise ValueError('Too many fields (max 64)')
        value=str(v)
        if value.strip():fields.append((str(k),value))
    def walk(obj,path='$',depth=0):
        if depth>MAX_DEPTH:raise ValueError('JSON nesting exceeds 8 levels')
        if isinstance(obj,dict):
            if len(obj)>MAX_FIELDS:raise ValueError('Too many object keys')
            for k,v in obj.items():walk(v,path+'.'+str(k),depth+1)
        elif isinstance(obj,list):
            if len(obj)>MAX_FIELDS:raise ValueError('Array exceeds 64 items')
            for i,v in enumerate(obj):walk(v,path+f'[{i}]',depth+1)
        elif isinstance(obj,str):add(path,obj)
        else:skipped.append({'field':path,'reason':'NON_TEXT_JSON_SCALAR','type':type(obj).__name__})
    def pairs(s,prefix):
        for key,val in parse_qsl(s,keep_blank_values=True,max_num_fields=MAX_FIELDS):add(prefix+'.'+key,val)
    if mode=='text':add('text',content)
    elif mode=='json':
        def no_duplicates(items):
            obj={}
            for k,v in items:
                if k in obj:raise ValueError('Duplicate JSON keys are not supported')
                obj[k]=v
            return obj
        try:walk(json.loads(content,object_pairs_hook=no_duplicates,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('Invalid JSON constant'))))
        except (json.JSONDecodeError,RecursionError) as e:raise ValueError('Invalid JSON') from e
    elif mode=='form':pairs(content,'form')
    elif mode=='http':
        lines=content.replace('\r\n','\n').split('\n');first=lines[0].split()
        if len(first)!=3 or not re.fullmatch('[A-Z]+',first[0]) or not first[2].startswith('HTTP/'):raise ValueError('Expected METHOD /path HTTP/1.1')
        target=urlsplit(first[1]);add('http.path',target.path);pairs(target.query,'query')
        headers={};body_at=len(lines)
        for i,line in enumerate(lines[1:],1):
            if line=='':body_at=i+1;break
            if ':' not in line:raise ValueError('Malformed HTTP header')
            k,v=line.split(':',1);k=k.strip().lower();v=v.strip()
            if k in headers:raise ValueError('Duplicate HTTP headers are not supported')
            headers[k]=v
            if k not in SENSITIVE and k not in {'host','content-length','content-type','connection','accept','accept-encoding'}:add('header.'+k,v)
        body='\n'.join(lines[body_at:]);ct=headers.get('content-type','').split(';')[0].lower()
        if body.strip():
            if ct=='application/json':
                # Reuse strict parser and prefix resulting paths.
                body_skipped=[]
                try:
                    body_fields=extract('json',body,body_skipped)
                except ValueError as e:
                    if body_skipped and str(e).startswith('No non-empty'):body_fields=[]
                    else:raise
                for k,v in body_fields:add('body'+k,v)
                skipped.extend(dict(s,field='body'+s['field']) for s in body_skipped)
            elif ct=='application/x-www-form-urlencoded':pairs(body,'body')
            else:add('body',body)
    else:raise ValueError('Unsupported mode')
    if not fields:raise ValueError('No non-empty textual values; typed JSON numbers, booleans and null are outside this text model scope')
    if sum(len(v) for _,v in fields)>MAX_CHARS:raise ValueError('Extracted values too large')
    return fields
