"""Answer keys: where the right places of a game are, read from its own debug information.

The game is built once with debug information. The exam gives the tool a copy without it. Both
have the same addresses, so the key fits, and the tool never sees a name that players' copies
would not have.
"""
import hashlib
import re
import subprocess

SCHEMA = "sledgehammer.exam-key/1"


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def ask(program, questions):
    """Lets gdb work out each expression. None starts with a symbol that gdb does not know."""
    args = ["gdb", "-q", "-nx", "-batch"]
    for q in questions:
        args += ["-ex", f"echo @@\\n", "-ex", q]
    out = subprocess.run([*args, str(program)], capture_output=True, text=True, timeout=300).stdout
    return [part.strip() for part in out.split("@@\n")[1:]]


def make(game, program, shipped):
    """The key of a game: places from the start of the program, for the copy that is given out."""
    spec, wants, asks = game["key"], [], []

    def want(expression, put):
        wants.append((expression, put))
        asks.append(f"output/x (unsigned long long)({expression})" if not put[0] == "function"
                    else f"info address {expression}")

    paths = [(("value", n, i), at) for n, v in spec.get("values", {}).items() for i, at in enumerate(v["at"])]
    paths += [(("player", "", i), at) for i, at in enumerate(spec.get("player", []))]
    paths += [(("write", n, 0), v["write"]["at"]) for n, v in game["play"].items() if "write" in v]
    for where, at in paths:
        for hop, expression in enumerate(at):
            want(expression, (*where, hop))
    for name, all_ in spec.get("functions", {}).items():
        for function in all_:
            want(function, ("function", name, function))
    start = ask(program, ["info files"])[0]
    base = int(re.search(r"0x([0-9a-f]+) - 0x[0-9a-f]+ is \.text", start)[1], 16) & ~0xFFFF
    key = dict(schema=SCHEMA, game=game["id"], build=sha256(shipped), values={}, player=[],
               functions={n: [] for n in spec.get("functions", {})}, write={})
    found = {}
    for (expression, put), answer in zip(wants, ask(program, asks), strict=True):
        got = re.search(r"0x([0-9a-f]+)", answer)
        if not got:
            raise ValueError(f"{game['id']}: nothing is called {expression}: {answer}")
        number = int(got[1], 16)
        if put[0] == "function":
            key["functions"][put[1]].append(number - base)
        else:
            found.setdefault(put[:3], []).append(number - base if put[3] == 0 else number)
    for (what, name, _), path in found.items():
        if what == "value":
            entry = key["values"].setdefault(name, dict(type=spec["values"][name]["type"],
                                                        divide=spec["values"][name].get("divide", 1), at=[]))
            entry["at"].append(path)
        elif what == "player":
            key["player"].append(path)
        else:
            key["write"][name] = dict(type=game["play"][name]["write"]["type"], at=path)
    return key
