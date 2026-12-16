# Deliberately weak lab fixture; never use in production.
import hashlib
hashlib.md5(b'demo')
hashlib.sha1(b'demo')
hashlib.sha256(b'demo')
