#!/usr/bin/env python3
"""hmac_auth: HMAC-based message authentication."""
import hashlib, hmac, time, json, sys

def sign(key: bytes, message: bytes, algo: str = "sha256") -> str:
    return hmac.new(key, message, getattr(hashlib, algo)).hexdigest()

def verify(key: bytes, message: bytes, signature: str, algo: str = "sha256") -> bool:
    expected = sign(key, message, algo)
    return hmac.compare_digest(expected, signature)

def sign_with_timestamp(key: bytes, message: bytes, algo: str = "sha256") -> dict:
    ts = str(int(time.time()))
    payload = ts.encode() + b"." + message
    sig = sign(key, payload, algo)
    return {"timestamp": ts, "signature": sig}

def verify_with_timestamp(key: bytes, message: bytes, ts: str, signature: str,
                          max_age: int = 300, algo: str = "sha256") -> bool:
    if abs(time.time() - int(ts)) > max_age:
        return False
    payload = ts.encode() + b"." + message
    return verify(key, payload, signature, algo)

def test():
    key = b"secret-key"
    msg = b"hello world"
    sig = sign(key, msg)
    assert verify(key, msg, sig)
    assert not verify(key, b"tampered", sig)
    assert not verify(b"wrong-key", msg, sig)
    # Different algos
    for algo in ["sha256", "sha512", "md5"]:
        s = sign(key, msg, algo)
        assert verify(key, msg, s, algo)
    # Timestamp auth
    result = sign_with_timestamp(key, msg)
    assert verify_with_timestamp(key, msg, result["timestamp"], result["signature"])
    assert not verify_with_timestamp(key, msg, result["timestamp"], result["signature"], max_age=0)
    print("All tests passed!")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        test()
    elif len(sys.argv) >= 3:
        key = sys.argv[1].encode()
        msg = sys.argv[2].encode()
        sig = sign(key, msg)
        print(f"HMAC: {sig}")
    else:
        print("Usage: hmac_auth.py <key> <message> | hmac_auth.py test")
