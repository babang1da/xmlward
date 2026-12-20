# xmlward in a container: one static binary on an empty image.
# The release workflow downloads the checksummed release binary into the build context as ./xmlward-linux-x86_64.
#   docker run --rm -v "$PWD":/work -w /work ghcr.io/babang1da/xmlward check suspicious.xml
FROM scratch
LABEL io.modelcontextprotocol.server.name="io.github.babang1da/xmlward" \
      org.opencontainers.image.source="https://github.com/babang1da/xmlward" \
      org.opencontainers.image.description="xmlward: memory-safe xmllint replacement, written in Rattle" \
      org.opencontainers.image.licenses="MIT"
COPY xmlward-linux-x86_64 /xmlward
WORKDIR /work
ENTRYPOINT ["/xmlward"]
CMD ["help"]
