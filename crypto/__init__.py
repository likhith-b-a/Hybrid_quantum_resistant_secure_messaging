try:
    from .hybrid_kem import PQC_AVAILABLE as pqc_available
except Exception:
    pqc_available = False
