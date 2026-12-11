# Dùng lại image connector chính thức vì đã có sẵn pycti đúng phiên bản OpenCTI
ARG OPENCTI_VERSION
FROM opencti/connector-mitre:${OPENCTI_VERSION}
COPY feeds.py demo-iocs.json /opt/threatflow/
ENTRYPOINT ["python3", "-u", "/opt/threatflow/feeds.py"]
