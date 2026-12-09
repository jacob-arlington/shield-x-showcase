#
# NOTE: THIS DOCKERFILE IS GENERATED VIA "apply-templates.sh"
#
# PLEASE DO NOT EDIT IT DIRECTLY.
#

FROM php:8.3-apache

# Refresh the Debian security packages at image build time. The PHP base image
# may be published before a distro security update is available, so relying on
# the base tag alone can leave the runtime behind the current stable fixes.
RUN set -eux; \
	apt-get update; \
	apt-get upgrade -y --no-install-recommends; \
	rm -rf /var/lib/apt/lists/*

# The upstream PHP image is compiled against its release-time curl and SQLite
# libraries.  Install the current fixed library releases under /usr/local so
# PHP uses them at runtime even when the base image has not yet been rebuilt.
# Each source archive is version and SHA-256 pinned to keep the build
# reproducible and to prevent an unchecked network artifact becoming runtime
# code.
ARG SHIELDX_CURL_VERSION=8.20.0
ARG SHIELDX_CURL_SHA256=63fe2dc148ba0ceae89922ef838f7e5c946272c2e78b7c59fab4b79d3ce2b896
ARG SHIELDX_SQLITE_AUTOCONF=3530200
ARG SHIELDX_SQLITE_SHA256=588ad51949419a56ebe81fe56193d510c559eb94c9a57748387860b5d3069316
RUN set -eux; \
	apt-get update; \
	apt-get install -y --no-install-recommends build-essential ca-certificates curl libssl-dev xz-utils zlib1g-dev; \
	mkdir -p /usr/src/shieldx-runtime; \
	curl -fsSLo /tmp/curl.tar.xz "https://curl.se/download/curl-${SHIELDX_CURL_VERSION}.tar.xz"; \
	echo "${SHIELDX_CURL_SHA256}  /tmp/curl.tar.xz" | sha256sum -c -; \
	tar -xJf /tmp/curl.tar.xz -C /usr/src/shieldx-runtime; \
	cd "/usr/src/shieldx-runtime/curl-${SHIELDX_CURL_VERSION}"; \
	./configure --prefix=/usr/local --includedir=/usr/local/include/shieldx-curl --disable-static --enable-versioned-symbols --with-openssl --with-zlib --without-libidn2 --without-libpsl --without-libssh2 --without-nghttp2 --without-nghttp3 --without-brotli; \
	make -j"$(nproc)"; \
	make install; \
	curl -fsSLo /tmp/sqlite.tar.gz "https://www.sqlite.org/2026/sqlite-autoconf-${SHIELDX_SQLITE_AUTOCONF}.tar.gz"; \
	echo "${SHIELDX_SQLITE_SHA256}  /tmp/sqlite.tar.gz" | sha256sum -c -; \
	tar -xzf /tmp/sqlite.tar.gz -C /usr/src/shieldx-runtime; \
	cd "/usr/src/shieldx-runtime/sqlite-autoconf-${SHIELDX_SQLITE_AUTOCONF}"; \
	CFLAGS='-O2 -DSQLITE_ENABLE_COLUMN_METADATA' ./configure --prefix=/usr/local --disable-static; \
	make -j"$(nproc)"; \
	make install; \
	ldconfig; \
	rm -rf /usr/src/shieldx-runtime /tmp/curl.tar.xz /tmp/sqlite.tar.gz /var/lib/apt/lists/*

# persistent dependencies
RUN set -eux; \
	apt-get update; \
	apt-get install -y --no-install-recommends \
# Ghostscript is required for rendering PDF previews
		ghostscript \
# pull in AV1 & HEVC image encoding (and not just decoding)
# https://github.com/docker-library/wordpress/issues/996
		libheif-plugin-aomenc \
		libheif-plugin-x265 \
	; \
	rm -rf /var/lib/apt/lists/*

# install the PHP extensions we need (https://make.wordpress.org/hosting/handbook/handbook/server-environment/#php-extensions)
RUN set -ex; \
	\
	savedAptMark="$(apt-mark showmanual)"; \
	\
	apt-get update; \
	apt-get install -y --no-install-recommends \
		libavif-dev \
		libfreetype6-dev \
		libicu-dev \
		libjpeg-dev \
		libmagickwand-dev \
		libpng-dev \
		libwebp-dev \
		libzip-dev \
	; \
	\
	docker-php-ext-configure gd \
		--with-avif \
		--with-freetype \
		--with-jpeg \
		--with-webp \
	; \
	docker-php-ext-install -j "$(nproc)" \
		bcmath \
		exif \
		gd \
		intl \
		mysqli \
		zip \
	; \
# https://pecl.php.net/package/imagick
	pecl install imagick-3.8.1; \
	docker-php-ext-enable imagick; \
	rm -r /tmp/pear; \
	\
# some misbehaving extensions end up outputting to stdout 🙈 (https://github.com/docker-library/wordpress/issues/669#issuecomment-993945967)
	out="$(php -r 'exit(0);')"; \
	[ -z "$out" ]; \
	err="$(php -r 'exit(0);' 3>&1 1>&2 2>&3)"; \
	[ -z "$err" ]; \
	\
	extDir="$(php -r 'echo ini_get("extension_dir");')"; \
	[ -d "$extDir" ]; \
# reset apt-mark's "manual" list so that "purge --auto-remove" will remove all build dependencies
	apt-mark auto '.*' > /dev/null; \
	apt-mark manual $savedAptMark; \
	ldd "$extDir"/*.so \
		| awk '/=>/ { so = $(NF-1); if (index(so, "/usr/local/") == 1) { next }; gsub("^/(usr/)?", "", so); printf "*%s\n", so }' \
		| sort -u \
		| xargs -r dpkg-query --search \
		| cut -d: -f1 \
		| sort -u \
		| xargs -rt apt-mark manual; \
	\
	apt-get purge -y --auto-remove -o APT::AutoRemove::RecommendsImportant=false; \
	rm -rf /var/lib/apt/lists/*; \
	\
	! { ldd "$extDir"/*.so | grep 'not found'; }; \
# check for output like "PHP Warning:  PHP Startup: Unable to load dynamic library 'foo' (tried: ...)
	err="$(php --version 3>&1 1>&2 2>&3)"; \
	[ -z "$err" ]

# ImageMagick is optional for WordPress and GD remains available. Disable the
# extension until Debian ships the current upstream security release rather
# than serving an image-processing library with unresolved high findings.
RUN set -eux; \
	rm -f "$PHP_INI_DIR/conf.d/docker-php-ext-imagick.ini"

# set recommended PHP.ini settings
# see https://secure.php.net/manual/en/opcache.installation.php
# enabled by default in the php images: https://github.com/docker-library/php/pull/1587
RUN set -eux; \
	{ \
		echo 'opcache.memory_consumption=128'; \
		echo 'opcache.interned_strings_buffer=8'; \
		echo 'opcache.max_accelerated_files=4000'; \
		echo 'opcache.revalidate_freq=2'; \
	} > "$PHP_INI_DIR/conf.d/opcache-recommended.ini"
# https://wordpress.org/support/article/editing-wp-config-php/#configure-error-logging
RUN set -eux; \
	{ \
# https://www.php.net/manual/en/errorfunc.constants.php
# https://github.com/docker-library/wordpress/issues/420#issuecomment-517839670
		echo 'error_reporting = E_ERROR | E_WARNING | E_PARSE | E_CORE_ERROR | E_CORE_WARNING | E_COMPILE_ERROR | E_COMPILE_WARNING | E_RECOVERABLE_ERROR'; \
		echo 'display_errors = Off'; \
		echo 'display_startup_errors = Off'; \
		echo 'log_errors = On'; \
		echo 'error_log = /dev/stderr'; \
		echo 'log_errors_max_len = 1024'; \
		echo 'ignore_repeated_errors = On'; \
		echo 'ignore_repeated_source = Off'; \
		echo 'html_errors = Off'; \
	} > "$PHP_INI_DIR/conf.d/error-logging.ini"

RUN set -eux; \
	a2enmod rewrite expires; \
	\
# https://httpd.apache.org/docs/2.4/mod/mod_remoteip.html
	a2enmod remoteip; \
	{ \
		echo 'RemoteIPHeader X-Forwarded-For'; \
# these IP ranges are reserved for "private" use and should thus *usually* be safe inside Docker
		echo 'RemoteIPInternalProxy 10.0.0.0/8'; \
		echo 'RemoteIPInternalProxy 172.16.0.0/12'; \
		echo 'RemoteIPInternalProxy 192.168.0.0/16'; \
		echo 'RemoteIPInternalProxy 169.254.0.0/16'; \
		echo 'RemoteIPInternalProxy 127.0.0.0/8'; \
	} > /etc/apache2/conf-available/remoteip.conf; \
	a2enconf remoteip; \
# https://github.com/docker-library/wordpress/issues/383#issuecomment-507886512
# (replace all instances of "%h" with "%a" in LogFormat)
	find /etc/apache2 -type f -name '*.conf' -exec sed -ri 's/([[:space:]]*LogFormat[[:space:]]+"[^"]*)%h([^"]*")/\1%a\2/g' '{}' +

RUN set -eux; \
	apt-get update; \
	apt-get install -y --no-install-recommends msmtp-mta; \
	rm -rf /var/lib/apt/lists/*; \
	{ \
		echo 'defaults'; \
		echo 'auth off'; \
		echo 'tls off'; \
		echo 'account default'; \
		echo 'host mailpit'; \
		echo 'port 1025'; \
		echo 'from wordpress@localhost'; \
	} > /etc/msmtprc; \
	chmod 0644 /etc/msmtprc; \
	{ \
		echo 'sendmail_path = /usr/bin/msmtp -t'; \
	} > "$PHP_INI_DIR/conf.d/mailpit.ini"

RUN set -eux; \
	version='7.0'; \
	sha1='e50bb75667ecaa0eac0694fb3c7b024afc96fde0'; \
	\
	curl -o wordpress.tar.gz -fL "https://wordpress.org/wordpress-$version.tar.gz"; \
	echo "$sha1 *wordpress.tar.gz" | sha1sum -c -; \
	\
# upstream tarballs include ./wordpress/ so this gives us /usr/src/wordpress
	tar -xzf wordpress.tar.gz -C /usr/src/; \
	rm wordpress.tar.gz; \
	\
# https://wordpress.org/support/article/htaccess/
	[ ! -e /usr/src/wordpress/.htaccess ]; \
	{ \
		echo '# BEGIN WordPress'; \
		echo ''; \
		echo 'RewriteEngine On'; \
		echo 'RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]'; \
		echo 'RewriteBase /'; \
		echo 'RewriteRule ^index\.php$ - [L]'; \
		echo 'RewriteCond %{REQUEST_FILENAME} !-f'; \
		echo 'RewriteCond %{REQUEST_FILENAME} !-d'; \
		echo 'RewriteRule . /index.php [L]'; \
		echo ''; \
		echo '# END WordPress'; \
	} > /usr/src/wordpress/.htaccess; \
	\
	. /etc/apache2/envvars; \
	chown -R "$APACHE_RUN_USER:$APACHE_RUN_GROUP" /usr/src/wordpress; \
# pre-create wp-content (and single-level children) for folks who want to bind-mount themes, etc so permissions are pre-created properly instead of root:root
# wp-content/cache: https://github.com/docker-library/wordpress/issues/534#issuecomment-705733507
	mkdir wp-content; \
	for dir in /usr/src/wordpress/wp-content/*/ cache; do \
		dir="$(basename "${dir%/}")"; \
		mkdir "wp-content/$dir"; \
	done; \
	chown -R "$APACHE_RUN_USER:$APACHE_RUN_GROUP" wp-content; \
	chmod -R 1777 wp-content

# Seed the private Recovery volume with the runtime identity already assigned
# by the base image. Runtime startup must not guess an account or repair
# ownership outside the WordPress installation.
RUN mkdir -p /var/www/shieldx-recovery \
	&& chown --reference=/usr/src/wordpress /var/www/shieldx-recovery \
	&& chmod 0750 /var/www/shieldx-recovery

VOLUME /var/www/html

COPY wp-config-docker.php /usr/src/wordpress/
RUN chown --reference=/usr/src/wordpress /usr/src/wordpress/wp-config-docker.php
COPY docker-entrypoint.sh /usr/local/bin/
# https://github.com/docker-library/wordpress/issues/969
RUN ln -svfT docker-entrypoint.sh /usr/local/bin/docker-ensure-installed.sh

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["apache2-foreground"]
