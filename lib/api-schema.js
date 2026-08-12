/**
 * Reticle - API Schema Discovery Module
 * Auto-detects REST, GraphQL, and OpenAPI endpoints.
 * Extracts schemas, mutations, queries, and undocumented parameters.
 */

const APIDiscovery = (() => {
  let _running = false;
  let _aborted = false;

  // Common API documentation/schema paths
  const SCHEMA_PATHS = [
    "/swagger.json", "/swagger/v1/swagger.json", "/swagger.yaml",
    "/openapi.json", "/openapi.yaml", "/api-docs", "/api-docs.json",
    "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/docs", "/redoc", "/swagger-ui.html", "/swagger-ui/",
    "/_api/docs", "/api/schema", "/api/spec",
    "/graphql", "/graphiql", "/playground", "/altair",
    "/api/graphql", "/gql", "/query",
    "/.well-known/openapi.json",
  ];

  // Common REST API versioned paths
  const API_PREFIXES = ["/api", "/api/v1", "/api/v2", "/api/v3", "/rest", "/rest/v1"];

  // Common resource names for REST enumeration
  const COMMON_RESOURCES = [
    "users", "user", "accounts", "account", "auth", "login", "register",
    "profile", "profiles", "settings", "config", "configuration",
    "posts", "articles", "comments", "messages", "notifications",
    "products", "orders", "payments", "invoices", "transactions",
    "files", "uploads", "documents", "images", "media",
    "admin", "dashboard", "stats", "analytics", "reports",
    "search", "filter", "export", "import", "download",
    "tokens", "sessions", "keys", "secrets",
    "health", "status", "info", "version", "ping",
    "webhooks", "callbacks", "events", "logs",
    "roles", "permissions", "groups", "teams", "organizations",
  ];

  /**
   * Probe for API schema endpoints.
   */
  async function discoverSchemas(baseOrigin) {
    _running = true;
    _aborted = false;

    const results = {
      origin: baseOrigin,
      schemas: [],
      graphql: null,
      restEndpoints: [],
    };

    // Check schema paths
    for (const path of SCHEMA_PATHS) {
      if (_aborted) break;

      try {
        const url = baseOrigin + path;
        const resp = await fetch(url, {
          credentials: "include",
          signal: AbortSignal.timeout(5000),
          headers: { "Accept": "application/json" },
        });

        if (resp.status === 200) {
          const contentType = resp.headers.get("content-type") || "";
          const body = await resp.text();

          if (contentType.includes("json") || body.trim().startsWith("{")) {
            try {
              const json = JSON.parse(body);

              // OpenAPI/Swagger detection
              if (json.openapi || json.swagger || json.paths) {
                results.schemas.push({
                  url,
                  type: "openapi",
                  version: json.openapi || json.swagger || "unknown",
                  title: json.info?.title || "",
                  pathCount: json.paths ? Object.keys(json.paths).length : 0,
                  paths: json.paths ? Object.keys(json.paths) : [],
                });
              }

              // GraphQL introspection
              if (json.data?.__schema || path.includes("graphql")) {
                results.graphql = { url, introspection: !!json.data?.__schema };
              }
            } catch (e) {}
          }

          // GraphQL detection via POST
          if (path.includes("graphql") && !results.graphql) {
            const gqlResp = await testGraphQL(url);
            if (gqlResp) results.graphql = gqlResp;
          }
        }
      } catch (e) {}
    }

    // Enumerate REST endpoints
    if (!_aborted) {
      results.restEndpoints = await enumerateRestEndpoints(baseOrigin);
    }

    _running = false;
    return results;
  }

  /**
   * Test if a URL is a GraphQL endpoint and attempt introspection.
   */
  async function testGraphQL(url) {
    // Introspection query
    const introspectionQuery = {
      query: `{__schema{types{name,fields{name,args{name,type{name}}}}}}`,
    };

    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(introspectionQuery),
        credentials: "include",
        signal: AbortSignal.timeout(5000),
      });

      const body = await resp.text();
      const json = JSON.parse(body);

      if (json.data?.__schema) {
        const types = json.data.__schema.types || [];
        const userTypes = types.filter((t) =>
          !t.name.startsWith("__") && t.fields && t.fields.length > 0
        );

        return {
          url,
          introspection: true,
          types: userTypes.map((t) => ({
            name: t.name,
            fields: t.fields.map((f) => ({
              name: f.name,
              args: f.args?.map((a) => a.name) || [],
            })),
          })),
          typeCount: userTypes.length,
        };
      }

      // Check if endpoint responds to GraphQL but introspection is disabled
      if (json.errors && json.errors.some((e) => /introspection/i.test(e.message || ""))) {
        return { url, introspection: false, blocked: true };
      }

      // Try a simple query to verify it's GraphQL
      if (json.errors || json.data) {
        return { url, introspection: false, isGraphQL: true };
      }
    } catch (e) {}

    return null;
  }

  /**
   * Enumerate common REST API endpoints.
   */
  async function enumerateRestEndpoints(baseOrigin) {
    const endpoints = [];

    for (const prefix of API_PREFIXES) {
      if (_aborted) break;

      for (const resource of COMMON_RESOURCES) {
        if (_aborted) break;

        const url = `${baseOrigin}${prefix}/${resource}`;
        try {
          const resp = await fetch(url, {
            method: "GET",
            credentials: "include",
            signal: AbortSignal.timeout(3000),
            headers: { "Accept": "application/json" },
          });

          if (resp.status !== 404 && resp.status !== 0) {
            const contentType = resp.headers.get("content-type") || "";
            endpoints.push({
              url,
              method: "GET",
              status: resp.status,
              contentType: contentType.split(";")[0],
              isJson: contentType.includes("json"),
            });
          }
        } catch (e) {}
      }

      // If first prefix found results, don't test all prefixes
      if (endpoints.length > 3) break;
    }

    return endpoints;
  }

  /**
   * Extract parameters and methods from an OpenAPI schema.
   */
  function parseOpenAPISchema(schema) {
    const endpoints = [];

    if (!schema.paths) return endpoints;

    for (const [path, methods] of Object.entries(schema.paths)) {
      for (const [method, details] of Object.entries(methods)) {
        if (["get", "post", "put", "delete", "patch"].includes(method)) {
          const params = [];

          // Path parameters
          if (details.parameters) {
            details.parameters.forEach((p) => {
              params.push({ name: p.name, in: p.in, required: p.required, type: p.schema?.type });
            });
          }

          // Request body
          let bodySchema = null;
          if (details.requestBody?.content) {
            const jsonContent = details.requestBody.content["application/json"];
            if (jsonContent?.schema) {
              bodySchema = jsonContent.schema;
            }
          }

          endpoints.push({
            path,
            method: method.toUpperCase(),
            summary: details.summary || "",
            parameters: params,
            bodySchema,
            security: details.security || [],
          });
        }
      }
    }

    return endpoints;
  }

  /**
   * Convert discovery results to findings.
   */
  function toFindings(results) {
    const findings = [];

    for (const schema of (results.schemas || [])) {
      findings.push({
        severity: "medium",
        category: "API Documentation Exposed",
        title: `OpenAPI/Swagger schema exposed at ${schema.url}`,
        description: `API documentation is publicly accessible, revealing ${schema.pathCount} endpoint paths.`,
        url: schema.url,
        evidence: `Type: ${schema.type}\nVersion: ${schema.version}\nTitle: ${schema.title}\nPaths: ${schema.pathCount}`,
        module: "api-schema",
      });
    }

    if (results.graphql) {
      const sev = results.graphql.introspection ? "high" : "medium";
      findings.push({
        severity: sev,
        category: "GraphQL Endpoint",
        title: `GraphQL endpoint discovered${results.graphql.introspection ? " with introspection enabled" : ""}`,
        description: results.graphql.introspection
          ? `GraphQL introspection is enabled, exposing the full schema including all types, fields, and mutations.`
          : `GraphQL endpoint detected. Introspection may be disabled.`,
        url: results.graphql.url,
        evidence: results.graphql.introspection
          ? `Types discovered: ${results.graphql.typeCount}`
          : `Endpoint responds to GraphQL queries`,
        module: "api-schema",
      });
    }

    return findings;
  }

  function isRunning() { return _running; }
  function abort() { _aborted = true; }

  return { discoverSchemas, testGraphQL, enumerateRestEndpoints, parseOpenAPISchema, toFindings, isRunning, abort };
})();
