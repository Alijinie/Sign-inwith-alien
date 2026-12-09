import { HttpError } from "./http.mjs";

export class AlienClient {
  #config;
  #discovery;
  #fetchImpl;

  constructor({ config, discovery, fetchImpl = fetch }) {
    this.#config = config;
    this.#discovery = discovery;
    this.#fetchImpl = fetchImpl;
  }

  async #request(url, options, label) {
    let response;
    try {
      response = await this.#fetchImpl(url, {
        ...options,
        signal: AbortSignal.timeout(this.#config.upstreamTimeoutMs)
      });
    } catch (error) {
      if (error?.name === "TimeoutError") {
        throw new HttpError(504, "upstream_timeout", `${label} request timed out`);
      }
      throw new HttpError(502, "upstream_unreachable", `${label} request failed: ${error.message}`);
    }

    const text = await response.text();
    let data = null;
    if (text.length > 0) {
      try {
        data = JSON.parse(text);
      } catch {
        if (response.ok) {
          throw new HttpError(502, "invalid_upstream_response", `${label} response was not valid JSON`);
        }
      }
    }
    return { response, data };
  }

  async exchange({ code, codeVerifier, providerAddress, redirectUri }) {
    const { doc } = await this.#discovery.resolve();
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: providerAddress,
      code_verifier: codeVerifier
    });
    if (redirectUri) body.set("redirect_uri", redirectUri);

    const { response, data } = await this.#request(
      doc.token_endpoint,
      {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: body.toString()
      },
      "Token"
    );

    if (!response.ok) {
      const codeName = typeof data?.error === "string" ? data.error : "token_exchange_failed";
      const description =
        typeof data?.error_description === "string"
          ? data.error_description
          : `Token endpoint returned HTTP ${response.status}`;
      throw new HttpError(response.status, codeName, description);
    }
    if (!data || typeof data !== "object") {
      throw new HttpError(502, "invalid_upstream_response", "Token endpoint returned an empty response");
    }
    if (typeof data.access_token !== "string" || data.access_token.length === 0) {
      throw new HttpError(502, "invalid_upstream_response", "Token response is missing access_token");
    }
    if (data.token_type !== undefined && String(data.token_type).toLowerCase() !== "bearer") {
      throw new HttpError(
        502,
        "unsupported_token_type",
        `Unexpected token_type: ${String(data.token_type)}. DPoP is not supported by this app.`
      );
    }
    return data;
  }

  async userinfo({ accessToken }) {
    const { doc } = await this.#discovery.resolve();
    const { response, data } = await this.#request(
      doc.userinfo_endpoint,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${accessToken}`
        }
      },
      "UserInfo"
    );

    if (!response.ok) {
      const codeName = typeof data?.error === "string" ? data.error : "userinfo_failed";
      const description =
        typeof data?.error_description === "string"
          ? data.error_description
          : typeof data?.error === "string"
            ? data.error
            : `UserInfo endpoint returned HTTP ${response.status}`;
      throw new HttpError(response.status, codeName, description);
    }
    if (!data || typeof data.sub !== "string" || data.sub.length === 0) {
      throw new HttpError(502, "invalid_upstream_response", "UserInfo response is missing sub");
    }
    return data;
  }
}
