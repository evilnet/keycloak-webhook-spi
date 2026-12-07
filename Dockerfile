# Multi-stage build for Keycloak with the webhook SPI and the shim jar

# Stage 1: Build both jars with Maven
FROM maven:3.9-eclipse-temurin-17 AS builder

WORKDIR /build

# Copy pom.xml first for dependency caching
COPY pom.xml .
COPY shim/pom.xml shim/
RUN mvn dependency:go-offline -B && mvn -f shim/pom.xml dependency:go-offline -B

# Copy source and build
COPY src/ src/
COPY shim/src/ shim/src/
RUN mvn clean package -DskipTests -B && mvn -f shim/pom.xml clean package -DskipTests -B

# Stage 2: Keycloak with both jars installed
FROM quay.io/keycloak/keycloak:26.0.0

# Copy the built JARs
COPY --from=builder /build/target/keycloak-webhook-spi-*.jar /build/shim/target/keycloak-irc-shim-*.jar /opt/keycloak/providers/

# Build Keycloak to register the providers
RUN /opt/keycloak/bin/kc.sh build

# Default entrypoint and command from base image
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
