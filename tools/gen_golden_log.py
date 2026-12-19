# Independent generator of the golden log of crates/journal-store/tests/golden-log.
# It follows the C2SP texts (tlog-tiles, tlog-checkpoint, signed-note) and RFC 6962 directly and shares no
# code with the Rust crate. Run: python3 -I tools/gen_golden_log.py <out dir> <vkey file>
import base64, hashlib, os, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ORIGIN = "cotj-journal.invalid/test"            # placeholder origin (the owner's name is still open)
SIZES = [1, 100, 256, 257, 600]                 # a checkpoint after each of these batches
SEED = hashlib.sha256(b"cotj j2 fixture key, not a secret").digest()

def entry(i):                                   # opaque entries of varying length
    return b"entry-%04d-" % i + b"x" * (i % 7)

def leaf(e): return hashlib.sha256(b"\x00" + e).digest()
def node(l, r): return hashlib.sha256(b"\x01" + l + r).digest()

ENTRIES = [entry(i) for i in range(SIZES[-1])]
LEAVES = [leaf(e) for e in ENTRIES]

def mth(lo, hi):                                # RFC 6962 section 2.1, over D[lo:hi]
    n = hi - lo
    if n == 0: return hashlib.sha256(b"").digest()
    if n == 1: return LEAVES[lo]
    k = 1
    while k * 2 < n: k *= 2
    return node(mth(lo, lo + k), mth(lo + k, hi))

def index_path(n):
    groups = []
    while True:
        groups.append(n % 1000); n //= 1000
        if n == 0: break
    groups.reverse()
    return "/".join(("x%03d" if i < len(groups) - 1 else "%03d") % g for i, g in enumerate(groups))

def put(out, rel, data):
    path = os.path.join(out, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f: f.write(data)

def tiles_for(size, out):
    level = 0
    while size // 256**level > 0:
        count = size // 256**level                          # complete nodes at height 8*level
        for n in range((count + 255) // 256):
            width = min(256, count - n * 256)
            data = b"".join(mth((n * 256 + i) * 256**level, (n * 256 + i + 1) * 256**level) for i in range(width))
            suffix = "" if width == 256 else ".p/%d" % width
            put(out, "tile/%d/%s%s" % (level, index_path(n), suffix), data)
        level += 1
    for n in range((size + 255) // 256):                    # entry bundles
        width = min(256, size - n * 256)
        data = b"".join(len(e).to_bytes(2, "big") + e for e in ENTRIES[n * 256:n * 256 + width])
        suffix = "" if width == 256 else ".p/%d" % width
        put(out, "tile/entries/%s%s" % (index_path(n), suffix), data)

def checkpoint_text(size):
    return ("%s\n%d\n%s\n" % (ORIGIN, size, base64.b64encode(mth(0, size)).decode())).encode()

def main(out, vkey_path):
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    kid = hashlib.sha256(ORIGIN.encode() + b"\n\x01" + pub).digest()[:4]
    for size in SIZES:
        tiles_for(size, out)
        text = checkpoint_text(size)
        note = text + b"\n" + "\u2014 {} {}\n".format(ORIGIN, base64.b64encode(kid + key.sign(text)).decode()).encode()
        put(out, "checkpoints/%d" % size, note)
        put(out, "checkpoint", note)
        put(out, "head", text)
    with open(vkey_path, "w") as f:
        f.write("%s+%s+%s\n" % (ORIGIN, kid.hex(), base64.b64encode(b"\x01" + pub).decode()))

main(sys.argv[1], sys.argv[2])
