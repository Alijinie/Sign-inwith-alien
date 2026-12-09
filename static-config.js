export const STATIC_CONFIG = Object.freeze({
  mode: "static",
  ssoBaseUrl: "https://sso.alien-api.com",
  issuer: "https://sso.alien-api.com",
  endpoints: Object.freeze({
    authorization: "https://sso.alien-api.com/oauth/authorize",
    token: "https://sso.alien-api.com/oauth/token",
    userinfo: "https://sso.alien-api.com/oauth/userinfo",
    jwks: "https://sso.alien-api.com/oauth/jwks",
    discovery: "https://sso.alien-api.com/.well-known/openid-configuration"
  }),
  demoProviderAddress: "",
  discoveryOk: true,
  discoveryError: null,
  providerRestricted: false
});
