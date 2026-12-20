# IntelFeed's Node-RED: the pinned base image plus the IntelFeed node
# package and a settings file baked outside /data, so nothing a flow writes
# can change the lockdown. Dependabot's docker block bumps the tag.
FROM nodered/node-red:5.0.12-24

COPY --chown=node-red:node-red settings.js /usr/src/node-red/intelfeed-settings.js
COPY --chown=node-red:node-red start.sh /usr/src/node-red/intelfeed-start.sh
# npm's global config: Manage palette installs skip releases under 7 days old.
COPY npmrc /usr/local/etc/npmrc

# The base image ships a flows file whose one tab, "Flow 1", holds a notice
# about Docker volumes. Docker copies the image's /data into a new, empty
# volume, so every fresh install would start with that tab. Remove it: a
# fresh install starts with no flows, and an existing volume is not touched.
RUN rm -f /data/flows.json

COPY --chown=node-red:node-red packages/node-red-intelfeed /usr/src/node-red/node-red-intelfeed
RUN npm install --no-audit --no-fund --omit=dev ./node-red-intelfeed

ENTRYPOINT ["sh", "/usr/src/node-red/intelfeed-start.sh"]
