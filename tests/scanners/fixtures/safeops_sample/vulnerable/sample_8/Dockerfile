FROM nginx:latest
        ENV APP_ENV=dev
        RUN pytest
RUN rails
RUN bundler
        COPY . /app
        WORKDIR /src
        EXPOSE 9000
        CMD ["postgres"]
        USER 1000
        HEALTHCHECK CMD ps aux || exit 1