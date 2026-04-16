from setuptools import setup, find_packages

setup(
    name="hybrid-crypto-messenger",
    version="1.0.0",
    description="Hybrid Post-Quantum Cryptographic Messenger",
    author="Your Name",
    packages=find_packages(),
    install_requires=[
        "cryptography>=41.0.0",
        "pqcrypto>=0.1.0",
    ],
    python_requires=">=3.8",
)