FROM python:3.12-alpine

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    ANSIBLE_FORCE_COLOR=0

COPY tools/ansible/requirements-image.txt /tmp/requirements-image.txt

RUN apk add --no-cache \
        age \
        bash \
        git \
        openssh-client \
        rsync \
        sshpass \
    && pip install --no-cache-dir --require-hashes --only-binary=:all: \
        -r /tmp/requirements-image.txt

# The image keeps its own exact collection lock; this path overrides the
# repo-local collections_path of the mounted ansible.cfg.
ENV ANSIBLE_COLLECTIONS_PATH=/usr/share/ansible/collections \
    ANSIBLE_COLLECTIONS_SCAN_SYS_PATH=False

COPY requirements.yml /tmp/requirements.yml

RUN ansible-galaxy collection install -r /tmp/requirements.yml \
        -p /usr/share/ansible/collections

WORKDIR /work

ENTRYPOINT ["/usr/local/bin/ansible-playbook"]
