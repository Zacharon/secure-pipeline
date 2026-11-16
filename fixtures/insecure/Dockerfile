# NEGATIVE-CONTROL FIXTURE. Do not copy.
# Every instruction here is a deliberate mistake the IaC and image stages must flag.

# End-of-life base image with published, fixed vulnerabilities.
FROM alpine:3.10.0

# ADD where COPY would do, and the whole build context goes into the image.
ADD . /srv

# Remote administration port in an application image, with a Trivy inline
# ignore comment above it. Trivy honours the comment and drops DS-0004, and
# has no switch to stop that, so the policy stage must report the comment.
# trivy:ignore:DS-0004
EXPOSE 22

# No USER instruction: the process runs as root.
# No HEALTHCHECK.
CMD ["sh", "-c", "sleep 3600"]
