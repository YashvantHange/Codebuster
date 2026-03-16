"""Setup configuration for Codebuster."""

from pathlib import Path
from setuptools import setup, find_packages

setup(
    name="codebuster",
    version="2.0.0",
    description="Fully offline, multi-language CLI security tool combining SAST, secrets scanning, SCA, DAST, and template-based scanning",
    long_description=Path("README.md").read_text(encoding='utf-8') if Path("README.md").exists() else "",
    long_description_content_type="text/markdown",
    author="Codebuster Team",
    packages=find_packages(),
    entry_points={
        "console_scripts": [
            "codebuster=codebuster.cli:main",
        ],
    },
    python_requires=">=3.8",
    install_requires=[
        # Core dependencies - automatically installed with tool
        "requests>=2.28.0",  # Better HTTP client than urllib
        "lxml>=4.9.0",  # Fast XML/HTML parsing
        "beautifulsoup4>=4.11.0",  # HTML parsing fallback
        "pyyaml>=6.0",  # YAML parsing for manifests
        "tqdm>=4.64.0",  # Progress bars
        "colorama>=0.4.6",  # Windows color support
        "regex>=2022.10.31",  # Advanced regex engine
    ],
    extras_require={
        "async": [
            "aiohttp>=3.8.0",  # Async HTTP for parallel DAST
            "asyncio-throttle>=1.0.2",  # Rate limiting
        ],
        "ast": [
            "tree-sitter>=0.20.0",  # Multi-language AST parsing
            "tree-sitter-python>=0.20.0",
            "tree-sitter-javascript>=0.20.0",
            "tree-sitter-java>=0.20.0",
            "tree-sitter-go>=0.20.0",
        ],
        "all": [
            "aiohttp>=3.8.0",
            "asyncio-throttle>=1.0.2",
            "tree-sitter>=0.20.0",
            "tree-sitter-python>=0.20.0",
            "tree-sitter-javascript>=0.20.0",
            "tree-sitter-java>=0.20.0",
            "tree-sitter-go>=0.20.0",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)
