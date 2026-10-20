"""段階 -> (バイナリ, ASLR, 期待する緩和策) の表。"""

# 段階 -> (バイナリ, ASLR, 期待する緩和策)
LEVELS = {
    1: ("hello_aarch64",        False, {"relro": "partial", "canary": "no",  "nx": "no",  "pie": "no"}),
    2: ("hello_aarch64",        True,  {"relro": "partial", "canary": "no",  "nx": "no",  "pie": "no"}),
    3: ("hello_aarch64_nx",     True,  {"relro": "partial", "canary": "no",  "nx": "yes", "pie": "no"}),
    4: ("hello_aarch64_prot",   True,  {"relro": "full",    "canary": "yes", "nx": "yes", "pie": "yes"}),
    5: ("hello_aarch64_fmt",    True,  {"relro": "full",    "canary": "yes", "nx": "yes", "pie": "yes"}),
    6: ("hello_aarch64_read",   True,  {"relro": "full",    "canary": "yes", "nx": "yes", "pie": "yes"}),
    7: ("hello_aarch64_win",    True,  {"relro": "partial", "canary": "no",  "nx": "yes", "pie": "no"}),
    8: ("hello_aarch64_safe",   True,  {"relro": "full",    "canary": "yes", "nx": "yes", "pie": "yes"}),
    9: ("hello_aarch64_global", True,  {"relro": "full",    "canary": "no",  "nx": "yes", "pie": "yes"}),
    10: ("hello_aarch64_read",  True,  {"relro": "full",    "canary": "yes", "nx": "yes", "pie": "yes"}),
    11: ("hello_aarch64",       True,  {"relro": "partial", "canary": "no",  "nx": "no",  "pie": "no"}),
    12: ("hello_aarch64_fmt",   True,  {"relro": "full",    "canary": "yes", "nx": "yes", "pie": "yes"}),
    13: ("hello_aarch64_fork",  True,  {"relro": "full",    "canary": "yes", "nx": "yes", "pie": "yes"}),
    14: ("hello_aarch64_big",   True,  {"relro": "full",    "canary": "yes", "nx": "yes", "pie": "yes"}),
    15: ("hello_aarch64_fmt_lazy", True, {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "yes"}),
    16: ("hello_aarch64_pivot",   True,  {"relro": "partial", "canary": "no",  "nx": "yes", "pie": "no"}),
    17: ("hello_aarch64_read",   True,  {"relro": "full",    "canary": "yes", "nx": "yes", "pie": "yes"}),
    18: ("hello_aarch64_piebrute", False, {"relro": "full",  "canary": "no",  "nx": "yes", "pie": "yes"}),
    19: ("hello_aarch64_fmt",     True,  {"relro": "full",    "canary": "yes", "nx": "yes", "pie": "yes"}),
    20: ("hello_aarch64_static",  True,  {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "no"}),
    21: ("hello_aarch64_dl",      True,  {"relro": "partial", "canary": "no",  "nx": "yes", "pie": "no"}),
}
