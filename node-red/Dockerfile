# IntelFeed's Node-RED: the pinned base image plus the IntelFeed node
# package and a settings file baked outside /data, so nothing a flow writes
# can change the lockdown. Dependabot's docker block bumps the tag.
FROM nodered/node-red:5.0.12-24

COPY --chown=node-red:node-red settings.js /usr/src/node-red/intelfeed-settings.js
COPY --chown=node-red:node-red theme/intelfeed.css /usr/src/node-red/intelfeed-theme.css
COPY --chown=node-red:node-red start.sh /usr/src/node-red/intelfeed-start.sh

COPY --chown=node-red:node-red packages/node-red-intelfeed /usr/src/node-red/node-red-intelfeed
RUN npm install --no-audit --no-fund --omit=dev ./node-red-intelfeed

ENTRYPOINT ["sh", "/usr/src/node-red/intelfeed-start.sh"]
