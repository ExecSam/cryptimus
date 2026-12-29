#!/usr/bin/env python3
"""Writes cargo-sources.json: every crate of Cargo.lock as a flatpak-builder source.

    cargo fetch --locked
    python packaging/flatpak/cargo-sources.py

Instead of flatpak-cargo-generator.py, which puts all crates in one folder:
`dpi` is locked twice at one version (crates.io and the winit fork), and
there one would overwrite the other. Here each source has its own folder.
Standard library only; the git crates are read from cargo's own checkouts.
"""

import json
import os
import tomllib
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CARGO_HOME = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
DEPENDENCIES = ("dependencies", "build-dependencies")
# What a crate built as a dependency does not use.
UNUSED = ("workspace", "patch", "replace", "profile", "badges", "dev-dependencies", "example", "test", "bench")


def key(name):
    return name if name.replace("-", "").replace("_", "").isalnum() and name.isascii() else json.dumps(name)


def value(v):
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{key(k)} = {value(x)}" for k, x in v.items()) + " }"
    if isinstance(v, list):
        return "[" + ", ".join(map(value, v)) + "]"
    return json.dumps(v, ensure_ascii=False)


def to_toml(table, path=()):
    """Tables as `[a.b]`, everything below a dependency or in a list inline."""
    plain, nested = [], []
    for k, v in table.items():
        inline = path and path[-1] in DEPENDENCIES
        (nested if isinstance(v, dict) and not inline else plain).append((k, v))
    out = [f"[{'.'.join(map(key, path))}]"] if path and (plain or not nested) else []
    out += [f"{key(k)} = {value(v)}" for k, v in plain]
    text = "\n".join(out) + "\n" if out else ""
    return text + "".join("\n" + to_toml(v, (*path, k)) for k, v in nested)


def dependency(spec, inherited):
    """One dependency entry with `workspace = true` resolved."""
    if not isinstance(spec, dict) or not spec.get("workspace"):
        return spec
    base = inherited if isinstance(inherited, dict) else {"version": inherited}
    merged = {**base, **{k: v for k, v in spec.items() if k not in ("workspace", "features", "default-features")}}
    features = base.get("features", []) + [f for f in spec.get("features", []) if f not in base.get("features", [])]
    if features:
        merged["features"] = features
    if spec.get("default-features"):
        merged["default-features"] = True
    return merged


def standalone(manifest, workspace):
    """A member's manifest without anything taken from its workspace."""
    out = {k: v for k, v in manifest.items() if k not in UNUSED}
    shared = workspace.get("package", {})
    out["package"] = {
        k: shared[k] if isinstance(v, dict) and v.get("workspace") else v
        for k, v in manifest["package"].items()
        # Paths of the workspace's own folder, and nothing a build reads.
        if k not in ("workspace", "readme", "license-file")
    }
    if out.get("lints", {}).get("workspace"):
        out["lints"] = workspace["lints"]
    for table in (out, *out.get("target", {}).values()):
        table.pop("dev-dependencies", None)
        for kind in DEPENDENCIES:
            if kind in table:
                shared = workspace.get("dependencies", {})
                table[kind] = {name: dependency(spec, shared.get(name)) for name, spec in table[kind].items()}
    return out


def crates_of(checkout):
    """{name: (folder, manifest, workspace)} of a repository."""
    found = {}
    manifests = {p.parent: tomllib.loads(p.read_text("utf-8")) for p in checkout.rglob("Cargo.toml") if valid(p)}
    for folder, manifest in manifests.items():
        if "package" not in manifest:
            continue
        above = (manifests[p] for p in (folder, *folder.parents) if "workspace" in manifests.get(p, {}))
        found.setdefault(manifest["package"]["name"], (folder, manifest, next(above, {}).get("workspace", {})))
    return found


def valid(path):
    try:
        tomllib.loads(path.read_text("utf-8"))
        return True
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return False  # a test fixture


def checkout_of(repo, commit):
    for folder in (CARGO_HOME / "git" / "checkouts").glob(f"{repo.lower()}-*/{commit[:7]}*"):
        return folder
    raise SystemExit(f"no checkout of {repo} at {commit}: run `cargo fetch --locked` first")


def main():
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text("utf-8"))
    sources, config, repos = [], {"vendored-sources": {"directory": "cargo/vendor"}}, {}
    config["crates-io"] = {"replace-with": "vendored-sources"}

    def put(folder, name, contents):
        sources.append({"type": "inline", "contents": contents, "dest": folder, "dest-filename": name})

    for package in lock["package"]:
        name, version, source = package["name"], package["version"], package.get("source")
        if source is None:
            continue  # ours, or under vendor/
        if source == CRATES_IO:
            folder = f"cargo/vendor/{name}-{version}"
            sources.append({
                "type": "archive",
                "archive-type": "tar-gzip",
                "url": f"https://static.crates.io/crates/{name}/{name}-{version}.crate",
                "sha256": package["checksum"],
                "dest": folder,
            })
            put(folder, ".cargo-checksum.json", json.dumps({"package": package["checksum"], "files": {}}))
            continue

        url = urlsplit(source.removeprefix("git+"))
        address, commit = f"https://{url.netloc}{url.path}", url.fragment
        repo = Path(url.path).name.removesuffix(".git")
        clone = f"flatpak-cargo/git/{repo}-{commit[:7]}"
        if clone not in repos:
            repos[clone] = crates_of(checkout_of(repo, commit)), checkout_of(repo, commit)
            sources.append({"type": "git", "url": address, "commit": commit, "dest": clone})
        crates, checkout = repos[clone]
        folder, manifest, workspace = crates[name]
        # By source, not by commit: one branch can be locked at two.
        vendored = f"git-{repo}"
        config[vendored] = {"directory": f"cargo/{vendored}"}
        config[source.removeprefix("git+").split("#")[0]] = {
            "git": address, **dict(parse_qsl(url.query)), "replace-with": vendored,
        }
        inside = folder.relative_to(checkout).as_posix()
        dest = f"cargo/{vendored}/{name}"
        sources.append({
            "type": "shell",
            "commands": [f'mkdir -p "{dest}"', f'cp -r --reflink=auto "{clone}/{inside}/." "{dest}"'],
        })
        put(dest, "Cargo.toml", to_toml(standalone(manifest, workspace)))
        put(dest, ".cargo-checksum.json", json.dumps({"package": None, "files": {}}))

    put("cargo", "config.toml", to_toml({"source": config}))
    text = json.dumps(sources, indent=4, ensure_ascii=False) + "\n"
    (HERE / "cargo-sources.json").write_text(text, "utf-8", newline="\n")
    print(f"{len(lock['package'])} packages, {len(repos)} git repositories")


if __name__ == "__main__":
    main()
