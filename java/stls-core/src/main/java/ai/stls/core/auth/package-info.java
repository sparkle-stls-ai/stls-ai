/**
 * API-key authentication: {@link ai.stls.core.auth.ApiKeyManager} (the
 * main entry point — validates keys, audits every attempt, keeps a
 * {@link ai.stls.core.auth.RedisKeyCache} in sync via a
 * {@link ai.stls.core.auth.BackgroundRefresher}), its source-of-truth
 * {@link ai.stls.core.auth.ApiKeyLoader} implementations
 * ({@link ai.stls.core.auth.StaticLoader},
 * {@link ai.stls.core.auth.FileLoader},
 * {@link ai.stls.core.auth.PostgresLoader}), and the plain
 * {@link ai.stls.core.auth.AuthConfig} for static bearer-token/API-key
 * checks with no loader/cache/refresh.
 *
 * Port of python/stls-core's {@code auth/} package and node/stls-core's
 * {@code auth/} directory (models.ts, loaders.ts, loaders-postgres.ts,
 * store.ts, manager.ts).
 *
 * Differences from Python/Node, both forced by the JVM having no
 * equivalent of "import this dependency only if it happens to be
 * installed" without reflection:
 * <ul>
 *   <li>{@link ai.stls.core.auth.FileLoader} is JSON-only — Python/Node
 *       both support YAML too, but only via an optional dependency that
 *       falls back to JSON when absent; this port behaves as if that
 *       dependency were always absent.</li>
 *   <li>{@link ai.stls.core.auth.PostgresLoader} pulls in the
 *       {@code org.postgresql:postgresql} JDBC driver as a normal,
 *       eager dependency, not a lazily-imported optional one — same
 *       simplification this port already made for Redis/Lettuce. Not
 *       verified against a real PostgreSQL instance (none available in
 *       this development environment) — same caveat node/stls-core's
 *       own loaders-postgres.ts carries.</li>
 * </ul>
 */
package ai.stls.core.auth;
