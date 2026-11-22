"""Isolated Python worker for three fixed computations; never interprets input as code.

The parent invokes this exact file using Python isolated mode, an empty credential
set, a temporary working directory and a wall-clock timeout. These POSIX limits
also bound CPU, memory, output files and descriptor usage. Containers add another
boundary; this is not an arbitrary hostile-code sandbox.
"""

import hashlib
import json
import resource
import sys


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (1, 1))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    request = json.loads(sys.stdin.buffer.read(65537))
    text = request["text"]
    if not isinstance(text, str) or len(text.encode()) > 16384:
        raise ValueError("input exceeds bound")
    operation = request["operation"]
    if operation == "sha256":
        result = hashlib.sha256(text.encode()).hexdigest()
    elif operation == "line_count":
        result = len(text.splitlines())
    elif operation == "json_keys":
        value = json.loads(text)
        if not isinstance(value, dict) or len(value) > 32 or any(len(key) > 100 for key in value):
            raise ValueError("JSON must be a bounded object")
        result = sorted(value)
    else:
        raise ValueError("unsupported fixed operation")
    print(json.dumps({"result": result}))


if __name__ == "__main__":
    main()
