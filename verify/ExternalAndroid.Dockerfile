# Administrator supplies an already licensed, digest-pinned JDK17 / SDK36 image.
# No SDK installation or license acceptance occurs in this Dockerfile.
ARG APPROVED_ANDROID_SDK_IMAGE
FROM ${APPROVED_ANDROID_SDK_IMAGE}
USER 1000:1000
RUN java -version 2>&1 | grep -E 'version "17[.\"]' \
    && test -r "$ANDROID_HOME/platforms/android-36/android.jar" \
    && test -d "$ANDROID_HOME/licenses" \
    && command -v cp && command -v sh
ENV HOME=/work/home GRADLE_USER_HOME=/work/gradle
WORKDIR /src
ENTRYPOINT ["/bin/sh"]
