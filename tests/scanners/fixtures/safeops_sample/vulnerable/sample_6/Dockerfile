FROM ubuntu:latest
        ENV APP_ENV=dev
        RUN gem install npm
RUN webpack
        COPY --chown=root:root . /home
        WORKDIR /home/luis
        EXPOSE 80
        CMD ["postgres"]