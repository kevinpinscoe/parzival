#!/usr/bin/env python3
"""Mutation checks for parzival-human.

Each mutation removes or inverts one protection in a temporary copy of the
repository. The unit tests must then fail. A mutation that survives means a
protection could be lost without any test noticing.

usage: python3 -I scripts/parzival-human-mutations.py
Exit status: 0 if every mutation was caught, 1 if any survived.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
H = "internal/human/"

# name, file, text to replace (must occur exactly once), replacement
MUTATIONS = [
    ("revoke failure ignored", "human.go", "if err := bao.revokeSelf(token); err != nil {", "if err := bao.revokeSelf(token); err != nil && false {"),
    ("token never revoked", "human.go", "if err := bao.revokeSelf(token); err != nil {", "if err := error(nil); err != nil {"),
    ("any HTTP status confirms the revocation", "bao.go", "if status != http.StatusNoContent {", "if status == 0 {"),
    ("sign-out failure ignored", "op.go", "if err := p.opSignout(cfg, env); err != nil {", "if err := p.opSignout(cfg, env); err != nil && false {"),
    ("session from a failed sign-in kept", "op.go", "if err != nil && ctx.Err() == nil {", "if err != nil && false {"),
    ("fallback when the SecretID cannot be read", "op.go", "if readErr != nil {", "if readErr != nil {\n\t\tsecretID, readErr = os.ReadFile(cfg.Home + \"/.config/parzival/\" + cfg.Profile + \".secret-id\")\n\t}\n\tif readErr != nil {"),
    ("desktop integration allowed", "op.go", ', "OP_BIOMETRIC_UNLOCK_ENABLED=false"', ""),
    ("command not checked before authentication", "human.go", "if err := p.trust.checkExecutable(cmd.Path, cmd.SHA256); err != nil {\n\t\treturn 0, failf(ExCommand,", "if err := error(nil); err != nil {\n\t\treturn 0, failf(ExCommand,"),
    ("command not re-checked before it starts", "human.go", "if err := p.trust.checkExecutable(cmd.Path, cmd.SHA256); err != nil {\n\t\treturn 0, failf(ExChildChanged,", "if err := error(nil); err != nil {\n\t\treturn 0, failf(ExChildChanged,"),
    ("op not checked", "human.go", 'if err := p.trust.checkExecutable(p.opBin, ""); err != nil {', "if err := error(nil); err != nil {"),
    ("config not checked", "config.go", "if err := p.trust.checkFile(path); err != nil {", "if err := error(nil); err != nil {"),
    ("checksum ignored", "trust.go", "got != sum {", "got != sum && false {"),
    ("symlinks accepted", "trust.go", "fi, err := os.Lstat(p)", "fi, err := os.Stat(p)"),
    ("writable files accepted", "trust.go", "&0o022 != 0:", "&0o022 != 0 && false:"),
    ("owner ignored", "trust.go", "case st.Uid != t.owner:", "case false:"),
    ("only the file is checked, not its directories", "trust.go", "if p == t.top {", "if true {"),
    ("gate 0 removed", "human.go", "if len(bad) == 0 {", "if true {"),
    ("user not checked", "human.go", "if p.ruid != p.euid || p.euid != cfg.UID {", "if false {"),
    ("host not checked", "human.go", "if shortHost(name) != shortHost(cfg.Host) {", "if false {"),
    ("any confirmation accepted", "tty.go", "if err != nil || typed != cfg.Profile {", "if err != nil || typed == \"\\x00\" {"),
    ("arguments shown raw", "tty.go", "return strconv.QuoteToASCII(s)", "_ = strconv.QuoteToASCII\n\treturn s"),
    ("signal after the fetch ignored", "human.go", "if f := sigs.interrupted(); f != nil {", "if f := sigs.interrupted(); f != nil && false {"),
    ("signal before the start ignored", "human.go", "r.with(func() {\n\t\tif r.got != 0 {\n\t\t\tf = failf(128+int(r.got), \"interrupted (%v); nothing was delivered\", r.got)\n\t\t\treturn", "r.with(func() {\n\t\tif false {\n\t\t\treturn"),
    ("terminal settings not restored", "op.go", "\trestore()\n", "\t_ = restore\n"),
    ("signal not forwarded", "human.go", "r.child.Signal(s)", "_ = r.child"),
    ("command inherits the environment", "child.go", "child.Env = env", "child.Env = append(os.Environ(), env...)"),
    ("redirects followed", "bao.go", "return http.ErrUseLastResponse", "return nil"),
    ("remote OpenBao accepted", "config.go", "!ap.Addr().IsLoopback() ||", ""),
    ("unknown settings accepted", "config.go", "dec.DisallowUnknownFields()", ""),
    ("SecretID not zeroed", "bao.go", "secret.Zero(secretID)", "_ = secretID"),
    ("RAM disk not closed", "human.go", "if err := dir.Close(); err != nil {", "if err := error(nil); err != nil {"),
    ("detach failure hidden", "human.go", "if err := dir.Close(); err != nil {", "if err := dir.Close(); err != nil && false {"),
]

MACOS_ONLY = {"terminal settings not restored"}


def go(args, cwd):
    env = dict(os.environ, TMPDIR="/tmp")
    return subprocess.run(["go", *args], cwd=cwd, env=env, capture_output=True, text=True)


def main():
    survived = broken = skipped = 0
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        work = os.path.join(tmp, "repo")
        shutil.copytree(REPO, work, ignore=shutil.ignore_patterns(".git", "ai-wt", "dist"))
        for name, file, old, new in MUTATIONS:
            if name in MACOS_ONLY and sys.platform != "darwin":
                print(f"skipped   {name}: its test needs macOS")
                skipped += 1
                continue
            path = os.path.join(work, H, file)
            with open(path) as f:
                original = f.read()
            if original.count(old) != 1:
                print(f"BROKEN    {name}: its text occurs {original.count(old)} times in {file}")
                broken += 1
                continue
            with open(path, "w") as f:
                f.write(original.replace(old, new))
            try:
                build = go(["build", "./internal/human"], work)
                if build.returncode:
                    print(f"BROKEN    {name}: does not compile\n{build.stderr}")
                    broken += 1
                    continue
                test = go(["test", "-count=1", "-failfast", "./internal/human"], work)
                if test.returncode == 0:
                    print(f"SURVIVED  {name}")
                    survived += 1
                else:
                    by = re.findall(r"^\s*--- FAIL: (\S+)", test.stdout, re.M)
                    print(f"caught    {name}  ({by[-1] if by else 'no test named'})")
            finally:
                with open(path, "w") as f:
                    f.write(original)
            sys.stdout.flush()
    print(f"{len(MUTATIONS)} mutations: {len(MUTATIONS) - survived - broken - skipped} caught, {survived} survived, {broken} broken, {skipped} skipped")
    return 1 if survived or broken else 0


sys.exit(main())
