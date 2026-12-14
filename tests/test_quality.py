"""Repository quality gates for Python 3.6 syntax, pydoc, and type annotations."""

import ast
import sys
import unittest
from pathlib import Path
from typing import Iterable, List


ROOT = Path(__file__).resolve().parent.parent
SOURCE_FILES = [
    ROOT / "bootstrap.py",
    ROOT / "postcheck.py",
    ROOT / "assets" / "motd" / "95-mybootstrap",
] + sorted((ROOT / "mybootstrap").glob("*.py"))


def _python_functions(tree: ast.AST) -> Iterable[ast.FunctionDef]:
    """Yield every regular Python function, including nested functions/methods.

    Args:
        tree: Parsed Python AST.

    Returns:
        Iterable of function definitions.
    """
    return (node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef))


class QualityGateTests(unittest.TestCase):
    """Enforce the project's no-untyped/no-undocumented Python contract."""

    def test_python36_grammar(self) -> None:
        """Require every production Python source to parse with Python 3.6 grammar."""
        for path in SOURCE_FILES:
            source = path.read_text(encoding="utf-8")
            try:
                if sys.version_info[:2] == (3, 6):
                    ast.parse(source, filename=str(path))
                else:
                    ast.parse(source, filename=str(path), feature_version=(3, 6))
            except SyntaxError as exc:
                self.fail("{} is not Python 3.6 compatible: {}".format(path, exc))

    def test_module_function_pydoc_and_typing(self) -> None:
        """Require module/function docstrings plus complete argument/return typing."""
        failures = []  # type: List[str]
        for path in SOURCE_FILES:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            module_doc = ast.get_docstring(tree)
            if module_doc is None or not module_doc.strip():
                failures.append("{}: missing module docstring".format(path.relative_to(ROOT)))
            for cls in (node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)):
                class_name = "{}:{} {}".format(path.relative_to(ROOT), cls.lineno, cls.name)
                class_doc = ast.get_docstring(cls)
                if class_doc is None or not class_doc.strip():
                    failures.append("{} missing class docstring".format(class_name))
            for function in _python_functions(tree):
                name = "{}:{} {}".format(path.relative_to(ROOT), function.lineno, function.name)
                function_doc = ast.get_docstring(function)
                if function_doc is None or not function_doc.strip():
                    failures.append("{} missing docstring".format(name))
                if function.returns is None:
                    failures.append("{} missing return annotation".format(name))
                arguments = list(function.args.args) + list(function.args.kwonlyargs)
                if function.args.vararg is not None:
                    arguments.append(function.args.vararg)
                if function.args.kwarg is not None:
                    arguments.append(function.args.kwarg)
                for argument in arguments:
                    if argument.arg in ("self", "cls"):
                        continue
                    if argument.annotation is None:
                        failures.append("{} argument {} missing annotation".format(name, argument.arg))
        if failures:
            self.fail("\n" + "\n".join(failures))

    def test_no_shell_true(self) -> None:
        """Forbid subprocess shell=True in production bootstrap sources."""
        failures = []  # type: List[str]
        for path in SOURCE_FILES:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                for keyword in node.keywords:
                    if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                        failures.append("{}:{} shell=True".format(path.relative_to(ROOT), node.lineno))
        if failures:
            self.fail("\n" + "\n".join(failures))


if __name__ == "__main__":
    unittest.main()
