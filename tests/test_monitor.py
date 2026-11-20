"""Unit security/coverage tests; no network, no synthetic production alerts."""
import pytest,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from monitor.common import client_ip
from monitor import agent
from sqli_ml import normalize

@pytest.mark.parametrize('peer,xff,trusted,expected',[
('198.51.100.5','203.0.113.5','','198.51.100.5'),
('127.0.0.1','203.0.113.5','127.0.0.1/32','203.0.113.5'),
('127.0.0.1','203.0.113.250,198.51.100.5','127.0.0.1/32','198.51.100.5'),
('127.0.0.1','203.0.113.5,10.0.0.5','127.0.0.1/32,10.0.0.0/24','203.0.113.5'),
('127.0.0.1','not-an-ip','127.0.0.1/32','127.0.0.1'),
('::1','2001:db8::1','::1/128','2001:db8::1'),
('127.0.0.1',','.join(['203.0.113.2']*17),'127.0.0.1/32','127.0.0.1'),
('broken','','','0.0.0.0'),
])
def test_ip(peer,xff,trusted,expected):assert client_ip(peer,xff,trusted)==expected

def test_private_fields_excluded():
    assert agent.extract_values('password=x&email=a%40b.com&token=x',b'','')==[]
    assert agent.extract_values('',b'{"session":{"q":"private"},"q":"book"}','application/json')==[('json','book')]

def test_allowlist_cannot_override_sensitive_denylist(monkeypatch):
    monkeypatch.setattr(agent,'FIELDS',{'password','email','q'})
    assert agent.extract_values('password=x&email=x&q=book',b'','')==[('query','book')]

def test_duplicate_fields_preserved():
    assert agent.extract_values('q=book&q=search',b'','')==[('query','book'),('query','search')]

def test_typed_scalars_not_changed_to_text():
    assert agent.extract_values('',b'{"q":42,"id":true}','application/json')==[]

def test_duplicate_json_rejected():
    with pytest.raises(ValueError):agent.extract_values('',b'{"q":"a","q":"b"}','application/json')

@pytest.mark.parametrize('query,body,ctype',[
('q=x&'*65,b'',''),('q='+'x'*20001,b'',''),('',b'{bad}','application/json'),('',b'{"q":'+b'['*12+b'"x"'+b']'*12+b'}','application/json'),('',b'q=\xff','application/x-www-form-urlencoded'),
])
def test_limits(query,body,ctype):
    with pytest.raises((ValueError,UnicodeError)):agent.extract_values(query,body,ctype)

def test_no_arbitrary_body_or_headers_inspected():
    assert agent.extract_values('',b"' OR 1=1 --",'text/plain')==[]

def test_path_privacy():assert agent.endpoint('/people/private-person')=='/{unregistered}'

def test_insecure_remote_central_rejected(monkeypatch):
    monkeypatch.setattr(agent,'TOKEN','x'*40);monkeypatch.setattr(agent,'CENTRAL','http://example.com');monkeypatch.setattr(agent,'ALLOW_HTTP',True)
    with pytest.raises(RuntimeError,match='HTTPS'):agent.validate()

def test_hop_by_hop_headers():
    h=[(b'connection',b'Keep-Alive, X-Hop'),(b'x-hop',b'secret'),(b'content-type',b'application/json')]
    assert agent.filter_headers(h)==[(b'content-type',b'application/json')]

def test_preprocessing_unchanged_semantics():assert normalize('%2527%2520OR%25201%253D1')=="' or 1=1"
