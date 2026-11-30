import os, pytest, shutil, tempfile
from tahsin_ct.runner import Tool
OSSL = os.environ.get("OSSL", "/tmp/t2/ossl/bin/openssl"); LIB = os.environ.get("OSSL_LIB", "/tmp/t2/ossl/lib")
@pytest.fixture(scope="session")
def tool(): 
    t = Tool(OSSL, LIB)
    if not t.available(): pytest.skip("OpenSSL 3.5 not available")
    return t
@pytest.fixture(scope="session")
def peer(): return Tool("/usr/bin/openssl")
@pytest.fixture
def engine(tool, peer):
    from tahsin_ct.compat import Engine
    return Engine(tool, tempfile.mkdtemp(prefix="ev-", dir="/tmp"), peer)
