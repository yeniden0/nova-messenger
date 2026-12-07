const { AndroidConfig, withStringsXml } = require('expo/config-plugins');

module.exports = function withAndroidAppLabel(config, { label }) {
  return withStringsXml(config, (config) => {
    config.modResults = AndroidConfig.Strings.setStringItem([
      { $: { name: 'app_name' }, _: label },
    ], config.modResults);
    return config;
  });
};
