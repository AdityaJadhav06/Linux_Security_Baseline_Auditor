"""Build hook that packages the canonical example policy into wheels."""

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py

EXAMPLE_POLICY = Path(__file__).resolve().parent / "examples" / "server-policy.json"
PACKAGE_POLICY_REL = Path("linsba") / "data" / "server-policy.json"


class BuildPyWithExamplePolicy(_build_py):
    def run(self):
        super().run()
        if getattr(self, "editable_mode", False):
            return
        if not EXAMPLE_POLICY.is_file():
            raise FileNotFoundError(f"Canonical example policy not found: {EXAMPLE_POLICY}")
        target = Path(self.build_lib) / PACKAGE_POLICY_REL
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(EXAMPLE_POLICY, target)

    def get_outputs(self, include_bytecode=1):
        outputs = list(super().get_outputs(include_bytecode=include_bytecode))
        if not getattr(self, "editable_mode", False):
            outputs.append(str(Path(self.build_lib) / PACKAGE_POLICY_REL))
        return outputs


setup(cmdclass={"build_py": BuildPyWithExamplePolicy})
