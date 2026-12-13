FROM alpine:latest
        ENV APP_ENV=dev
        RUN gem install npm
RUN requests
RUN django
        COPY . .
        WORKDIR /home/luis
        EXPOSE 6379
        CMD ["sh", "-c", "invalid_command"]
        
        HEALTHCHECK CMD ps aux || exit 1