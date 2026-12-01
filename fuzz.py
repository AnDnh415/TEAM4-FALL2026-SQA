import random
import string
import sys
import parser
import scanner
import graphtaint

random.seed(5710)
ITERATIONS = 1000
REPORT_FILE = "fuzz_report.txt"
crashes = []

EDGE_CASES = ["", " ", 10, "\x00", "a" * 1_000_000, "\n", "None", "null", "漢字" * 1000, "%s%d{}", "../../etc/passwd", "\'"]
SECRET_WORDS = ['pwd', 'password', 'passwd', 'admin_pass', 'user', 'crt', 'key'] 

# shared helpers feeding unexpected inputs automatically and watching whether it crashes
def randomString(max_len=50):
    pool = string.printable + "äöü漢字😀\x00"
    return "".join(random.choice(pool) for _ in range(random.randint(0, max_len)))


def randomValue(depth=0):
    choices = [
        lambda: None,
        lambda: random.randint(-10**9, 10**9),
        lambda: random.random(),
        lambda: randomString(),
        lambda: True,
        lambda: b"\xff\xfe",
    ]
    if depth < 3:
        choices.append(lambda: [randomValue(depth + 1) for _ in range(random.randint(0, 4))])
        choices.append(lambda: {randomString(10): randomValue(depth + 1) for _ in range(random.randint(0, 4))})
    return random.choice(choices)()


def deepNest(levels=2000):
    d = "leaf"
    for i in range(levels):
        d = {"k" + str(i): d}
    return d

# safeguard for nested objects
def safeRepr(args, limit=120):
    try:
        return repr(args)[:limit]
    except RecursionError:
        return "<input too deeply nested to display (deepNest)>"
    
def runFuzz(name, func, input_gen, iterations=ITERATIONS):
    seen = set()
    for _ in range(iterations):
        args = input_gen()
        try:
            func(*args)
        except Exception as e:
            sig = (name, type(e).__name__)
            if sig not in seen:
                seen.add(sig)
                crashes.append((name, type(e).__name__, str(e)[:120], safeRepr(args)[:120]))
    print(f"[{name}] {iterations} inputs, {len(seen)} distinct crash type(s)")

def runEdgeCases(name, func):
    seen = set()
    for x in EDGE_CASES:
        try: 
            func(x)
        except Exception as e:
            sig = (name, type(e).__name__)
            if sig not in seen:
                seen.add(sig)
                crashes.append((name, type(e).__name__, str(e)[:120], repr(x)[:120]))
    print(f"[{name}] Edge Cases, {len(seen)} distinct crash type(s)")

def runSecrets(name, func, y=0):
    seen = set()
    for x in SECRET_WORDS:
        try: 
            func(x, y)
        except Exception as e:
            sig = (name, type(e).__name__)
            if sig not in seen:
                seen.add(sig)
                crashes.append((name, type(e).__name__, str(e)[:120], repr(x)[:120]))
    print(f"[{name}] Testing Secret Words, {len(seen)} distinct crash type(s)")



# ================= SECTION 1: parser.py =================

# 1. parser.checkIfWeirdYAML
def fuzz_checkIfWeirdYAML():
    runFuzz("parser.checkIfWeirdYAML", parser.checkIfWeirdYAML,
            lambda: (randomValue(),))

# 2. parser.keyMiner(dic_, value)
def keyMinerInputs():
    if random.random() < 0.05:
        return (deepNest(), "leaf")
    return (randomValue(), randomValue())

def fuzz_keyMiner():
    runFuzz("parser.keyMiner", parser.keyMiner, keyMinerInputs)

# 3. parser.getKeyRecursively(dict_, list2hold, depth_)
def getKeyRecursivelyInputs():
    roll = random.random()
    if roll < 0.05:
        return (deepNest(), [], 0)
    if roll < 0.15:
        return (randomValue(), None, 0)
    return (randomValue(), [], random.choice([0, -1, 10**9, None, "x"]))

def fuzz_getKeyRecursively():
    runFuzz("parser.getKeyRecursively", parser.getKeyRecursively, getKeyRecursivelyInputs)

# 4. parser.getValuesRecursively(dict_)   -- generator: call list() on it
def getValuesRecursivelyInputs():
    if random.random() < 0.05:
        return (deepNest(),)
    return (randomValue(),)

def fuzz_getValuesRecursively():
    runFuzz("parser.getValuesRecursively",
            lambda d: list(parser.getValuesRecursively(d)), getValuesRecursivelyInputs)

# 5. parser.getValsFromKey(dict_, target, list_holder)
def getValsFromKeyInputs():
    roll = random.random()
    if roll < 0.05:
        return (deepNest(), "missing-key", [])
    if roll < 0.20:
        return ({"target": randomValue()}, "target", None)
    return (randomValue(), random.choice([randomString(10), None, 42]), [])

def fuzz_getValsFromKey():
    runFuzz("parser.getValsFromKey", parser.getValsFromKey, getValsFromKeyInputs)

SECTION_1 = [
    fuzz_checkIfWeirdYAML,
    fuzz_keyMiner,
    fuzz_getKeyRecursively,
    fuzz_getValuesRecursively,
    fuzz_getValsFromKey,
]

# ================= SECTION 2: scanner.py / graphtaint.py =================

# 6. scanner.scanUserName(k_ , val_lis)
def fuzz_scanUserName():
    runSecrets("scanner.scanUserName", scanner.scanUserName)
    #runFuzz("scanner.scanUserName", scanner.scanUserName, lambda: (randomValue(), randomValue()))

# 7. scanner.scanPasswords(k_ , val_lis)
def fuzz_scanPasswords():
    runSecrets("scanner.scanPasswords", scanner.scanPasswords)
    #runFuzz("scanner.scanPasswords", scanner.scanPasswords, lambda: (randomValue(),))

# 8. scanner.scanKeys(k_ , val_lis)
def fuzz_scanKeys():
    runSecrets("scanner.scanKeys", scanner.scanKeys)
    #runFuzz("scanner.isValidKey", scanner.isValidKey, lambda: (randomValue(),))

# 9. scanner.getItemFromSecret( dict_sec, pos )
def fuzz_getItemFromSecret():
    #runEdgeCases("scanner.getItemFromSecret", scanner.getItemFromSecret)
    runFuzz("scanner.getItemFromSecret", scanner.getItemFromSecret, lambda: (randomValue(), randomValue()))

# 10. graphtaint.constructHelmString(hiera_tuple)
def fuzz_constructHelmString():
    #runEdgeCases("graphtaint.constructHelmString", graphtaint.constructHelmString)
    runFuzz("graphtaint.constructHelmString", graphtaint.constructHelmString, lambda: (randomValue(),))

SECTION_2 = [
    # add Section 2 functions here
    fuzz_scanUserName,
    fuzz_scanPasswords,
    fuzz_scanKeys,
    fuzz_getItemFromSecret,
    fuzz_constructHelmString
]

# report entries
def writeReport():
    with open(REPORT_FILE, "w") as f:
        f.write(f"Fuzzing report: {len(crashes)} distinct crash(es)\n\n")
        for name, etype, msg, args in crashes:
            f.write(f"METHOD: {name}\n")
            f.write(f"EXCEPTION: {etype}: {msg}\n")
            try: 
                f.write(f"INPUT: {args}\n\n")
            except UnicodeEncodeError:
                f.write(f"INPUT: <undefined>\n\n")
    print(f"Report written to {REPORT_FILE}")


if __name__ == "__main__":
    for fuzzer in SECTION_1 + SECTION_2:
        fuzzer()
    writeReport()
    sys.exit(0)