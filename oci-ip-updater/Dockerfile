FROM python:3.15-slim

LABEL maintainer="LJF Cloud"
LABEL description="Automatically updates OCI Security List with dynamic IP"

# Install dependencies
COPY requirements.txt /app/
# crc32c and python-pkcs11 (deps of oci) have no prebuilt wheels for newer
# Python versions, so pip compiles them from source. Install a C toolchain
# for the build and remove it in the same layer to keep the image small.
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev \
    && pip install --no-cache-dir -r /app/requirements.txt \
    && apt-get purge -y --auto-remove gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

# Create app directory
WORKDIR /app

# Copy the update script
COPY update_security_list.py /app/

# Make script executable
RUN chmod +x /app/update_security_list.py

# Run the script
CMD ["python", "-u", "/app/update_security_list.py"]
