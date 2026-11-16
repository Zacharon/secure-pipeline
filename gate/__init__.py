"""Security gate shared by the local runner and the CI workflow."""

STAGES = ("policy", "workflow", "secrets", "sast", "sca", "iac", "image")
