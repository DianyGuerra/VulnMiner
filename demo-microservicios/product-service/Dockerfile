FROM openjdk:17-jdk-slim
USER root
WORKDIR /app
COPY target/product-service.jar app.jar
ENV SPRING_PROFILES_ACTIVE=dev
ENTRYPOINT ["java", "-jar", "app.jar"]
