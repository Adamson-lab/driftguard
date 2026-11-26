FROM python:3.12-slim
RUN useradd -r -u 10001 dg
WORKDIR /app
COPY pyproject.toml ./
COPY driftguard ./driftguard
COPY baseline ./baseline
COPY policies ./policies
COPY config ./config
RUN pip install --no-cache-dir . && mkdir /state && chown dg /state
USER 10001
ENV DRIFTGUARD_STATE=/state
ENTRYPOINT ["driftguard"]
CMD ["scan"]
