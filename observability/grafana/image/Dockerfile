FROM grafana/grafana:10.2.0@sha256:1ee0c54286b8ca09a3dd1419ff8653e7780a148a006ac088544203bb0affe550
USER root
ADD --checksum=sha256:dc6f4aff93f09945daea2cb5c68b0b29bbbc11635a642c739eff34d783eed324 https://grafana.com/api/plugins/yesoreyeram-infinity-datasource/versions/2.9.0/download?os=linux&arch=amd64 /tmp/infinity.zip
RUN mkdir -p /opt/nexora-plugins && unzip -q /tmp/infinity.zip -d /opt/nexora-plugins && chmod +x /opt/nexora-plugins/*/gpx_infinity_linux_amd64 && rm /tmp/infinity.zip
ENV GF_PATHS_PLUGINS=/opt/nexora-plugins
USER 472
