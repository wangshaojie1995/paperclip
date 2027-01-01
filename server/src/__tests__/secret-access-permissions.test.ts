import { randomUUID } from "node:crypto";
import express from "express";
import { and, eq } from "drizzle-orm";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  agents,
  authUsers,
  companies,
  companyMemberships,
  companySecretBindings,
  companySecrets,
  createDb,
  heartbeatRuns,
  issues,
  principalPermissionGrants,
  secretAccessEvents,
  teamMembers,
  teams,
} from "@paperclipai/db";
import {
  getEmbeddedPostgresTestSupport,
  startEmbeddedPostgresTestDatabase,
} from "./helpers/embedded-postgres.js";
import { authorizationReadScope } from "../services/authorization-read-scope.js";
import { ensureHumanRoleDefaultGrants } from "../services/principal-access-compatibility.js";
import { secretService } from "../services/secrets.js";
import { secretRoutes } from "../routes/secrets.js";
import { agentService } from "../services/agents.js";
import { createSecretProposalsService } from "../services/secret-proposals.js";
import { resolveExecutionRunAdapterConfig } from "../services/heartbeat/run-preparation.js";
import { readWarmTurnPrepareRevisionFingerprint } from "../services/heartbeat/warm-turn-prepare-fingerprint.js";
import { loadTeamDerivedLowTrustBoundary } from "../services/trust-preset-resolver.js";

const embeddedPostgresSupport = await getEmbeddedPostgresTestSupport();
const describeEmbeddedPostgres = embeddedPostgresSupport.supported ? describe : describe.skip;
type Db = ReturnType<typeof createDb>;

function boardActor(
  companyId: string,
  userId: string,
  membershipRole: "owner" | "admin" | "operator" | "viewer" = "operator",
): Express.Request["actor"] {
  return {
    type: "board",
    userId,
    companyIds: [companyId],
    memberships: [{ companyId, membershipRole, status: "active" }],
    source: "session",
    isInstanceAdmin: false,
  };
}

function agentActor(
  companyId: string,
  agentId: string,
  runId: string,
  responsibleUserId?: string | null,
): Express.Request["actor"] {
  return {
    type: "agent",
    agentId,
    companyId,
    runId,
    source: "agent_jwt",
    ...(responsibleUserId
      ? {
          onBehalfOfUserId: responsibleUserId,
          responsibleUserId,
          onBehalfOfMemberships: [{ companyId, membershipRole: "admin", status: "active" }],
        }
      : {}),
  } as Express.Request["actor"];
}

function createTestApp(db: Db, actor: Express.Request["actor"], mount: (app: express.Express) => void) {
  const app = express();
  app.use(express.json());
  app.use((req, _res, next) => {
    req.actor = actor;
    next();
  });
  app.use(authorizationReadScope);
  mount(app);
  app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    res.status(err.status ?? 500).json({
      error: err.message ?? "Internal server error",
      ...(err.details ? { details: err.details } : {}),
    });
  });
  return app;
}

describeEmbeddedPostgres("Secret Access Permissions for Agents, Humans, and Teams", { concurrent: false }, () => {
  let db!: Db;
  let tempDb: Awaited<ReturnType<typeof startEmbeddedPostgresTestDatabase>> | null = null;
  const createdCompanyIds: string[] = [];

  beforeAll(async () => {
    tempDb = await startEmbeddedPostgresTestDatabase("paperclip-secret-access-perms-");
    if (!tempDb) return;
    db = createDb(tempDb.connectionString);
  }, 120_000);

  afterAll(async () => {
    await tempDb?.cleanup();
  });

  async function seedFixture() {
    const [company] = await db
      .insert(companies)
      .values({
        name: `Secret ACL Co ${randomUUID().slice(0, 8)}`,
        issuePrefix: `SA${randomUUID().slice(0, 4).toUpperCase()}`,
      })
      .returning();
    createdCompanyIds.push(company!.id);

    const seedUser = async (role: "owner" | "admin" | "operator" | "viewer") => {
      const userId = `user-${randomUUID()}`;
      const now = new Date();
      await db.insert(authUsers).values({
        id: userId,
        name: `User ${userId.slice(-6)}`,
        email: `${userId}@example.test`,
        emailVerified: true,
        createdAt: now,
        updatedAt: now,
      });
      await db.insert(companyMemberships).values({
        companyId: company!.id,
        principalType: "user",
        principalId: userId,
        status: "active",
        membershipRole: role,
      });
      await ensureHumanRoleDefaultGrants(db, {
        companyId: company!.id,
        principalId: userId,
        membershipRole: role,
        grantedByUserId: null,
      });
      return userId;
    };

    const seedAgent = async (name: string) => {
      const [agent] = await db
        .insert(agents)
        .values({
          companyId: company!.id,
          name,
          role: "engineer",
          status: "idle",
          adapterType: "process",
          permissions: {},
        })
        .returning();
      await db.insert(companyMemberships).values({
        companyId: company!.id,
        principalType: "agent",
        principalId: agent!.id,
        status: "active",
        membershipRole: "operator",
      });
      return agent!;
    };

    const salesHuman = await seedUser("admin");
    const engHuman = await seedUser("admin");
    const aliceOperator = await seedUser("operator");
    const bobOperator = await seedUser("operator");
    const viewerUser = await seedUser("viewer");

    const salesAgent = await seedAgent("Sales SDR Agent");
    const engAgent = await seedAgent("Eng Backend Agent");
    const sharedBot = await seedAgent("Shared Social Bot");

    const [salesTeam] = await db
      .insert(teams)
      .values({
        companyId: company!.id,
        name: "Sales",
        slug: `sales-${randomUUID().slice(0, 6)}`,
        createdByUserId: salesHuman,
      })
      .returning();
    await db.insert(teamMembers).values([
      {
        companyId: company!.id,
        teamId: salesTeam!.id,
        subjectType: "user",
        subjectId: salesHuman,
        role: "lead",
        createdByUserId: salesHuman,
      },
      {
        companyId: company!.id,
        teamId: salesTeam!.id,
        subjectType: "agent",
        subjectId: salesAgent.id,
        role: "member",
        createdByUserId: salesHuman,
      },
    ]);

    return {
      company: company!,
      salesTeam: salesTeam!,
      salesHuman,
      engHuman,
      aliceOperator,
      bobOperator,
      viewerUser,
      salesAgent,
      engAgent,
      sharedBot,
    };
  }

  it("enforces individual, agent, and team secret ACLs, prevents 409 name/key oracles, and blocks use->manage privilege escalation", async () => {
    const {
      company,
      engHuman,
      aliceOperator,
      bobOperator,
      viewerUser,
      engAgent,
      sharedBot,
    } = await seedFixture();
    const secretsSvc = secretService(db);

    const aliceApp = createTestApp(db, boardActor(company.id, aliceOperator, "operator"), (app) => {
      app.use("/api", secretRoutes(db));
    });
    const bobApp = createTestApp(db, boardActor(company.id, bobOperator, "operator"), (app) => {
      app.use("/api", secretRoutes(db));
    });
    const engAdminApp = createTestApp(db, boardActor(company.id, engHuman, "admin"), (app) => {
      app.use("/api", secretRoutes(db));
    });
    const viewerApp = createTestApp(db, boardActor(company.id, viewerUser, "viewer"), (app) => {
      app.use("/api", secretRoutes(db));
    });

    await request(viewerApp).get(`/api/companies/${company.id}/secrets`).expect(403);
    await request(aliceApp)
      .post(`/api/companies/${company.id}/secret-provider-configs`)
      .send({ provider: "local_encrypted", displayName: "Operator Vault" })
      .expect(403);

    const aliceSecretRes = await request(aliceApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "X_API_TOKEN",
        value: "x_alice_private_token",
        visibility: "private",
        accessMembers: [
          { subjectType: "user", subjectId: bobOperator, accessLevel: "use" },
          { subjectType: "agent", subjectId: sharedBot.id, accessLevel: "use" },
        ],
      })
      .expect(201);
    const aliceSecretId = aliceSecretRes.body.id as string;
    expect(aliceSecretRes.body.visibility).toBe("private");
    expect(aliceSecretRes.body.scope).toBe("restricted");
    expect(aliceSecretRes.body.privacyOwnerUserId).toBe(aliceOperator);

    const engPrivateRes = await request(engAdminApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "X_API_TOKEN",
        value: "x_eng_private_token",
        visibility: "private",
      })
      .expect(201);
    expect(engPrivateRes.body.id).not.toBe(aliceSecretId);

    const openSecretRes = await request(engAdminApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "X_API_TOKEN",
        value: "x_company_open_token",
        visibility: "open",
      })
      .expect(201);
    expect(openSecretRes.body.visibility).toBe("open");
    expect(openSecretRes.body.scope).toBe("company");

    await request(engAdminApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "X_API_TOKEN",
        value: "x_company_open_dup",
        visibility: "open",
      })
      .expect(409);

    const engList = await request(engAdminApp).get(`/api/companies/${company.id}/secrets`).expect(200);
    expect(engList.body.some((s: { id: string }) => s.id === aliceSecretId)).toBe(false);
    expect(engList.body.some((s: { id: string }) => s.id === engPrivateRes.body.id)).toBe(true);
    expect(engList.body.some((s: { id: string }) => s.id === openSecretRes.body.id)).toBe(true);

    const engCatalog = await request(engAdminApp)
      .get(`/api/companies/${company.id}/secrets/catalog`)
      .expect(200);
    expect(engCatalog.body.some((s: { id: string }) => s.id === aliceSecretId)).toBe(false);

    await request(engAdminApp).get(`/api/secrets/${aliceSecretId}/access`).expect(404);
    await request(engAdminApp).get(`/api/secrets/${aliceSecretId}/usage`).expect(404);
    await request(engAdminApp)
      .post(`/api/secrets/${aliceSecretId}/rotate?breakGlass=true`)
      .send({ value: "hijack" })
      .expect(404);
    await request(engAdminApp).delete(`/api/secrets/${aliceSecretId}?breakGlass=true`).expect(404);

    const bobList = await request(bobApp).get(`/api/companies/${company.id}/secrets`).expect(200);
    const bobSeenAliceSecret = bobList.body.find((s: { id: string }) => s.id === aliceSecretId);
    expect(bobSeenAliceSecret).toMatchObject({
      id: aliceSecretId,
      visibility: "private",
      viewerAccessLevel: "use",
      canManage: false,
    });

    await request(bobApp).get(`/api/secrets/${aliceSecretId}/access`).expect(200);
    await request(bobApp).get(`/api/secrets/${aliceSecretId}/usage`).expect(200);
    await request(bobApp)
      .post(`/api/secrets/${aliceSecretId}/rotate`)
      .send({ value: "bob-overwrite" })
      .expect(403);
    await request(bobApp)
      .post(`/api/secrets/${aliceSecretId}/access`)
      .send({ subjectType: "agent", subjectId: engAgent.id, accessLevel: "use" })
      .expect(403);
    await request(bobApp).delete(`/api/secrets/${aliceSecretId}`).expect(403);

    await expect(
      secretsSvc.createBinding({
        companyId: company.id,
        secretId: aliceSecretId,
        targetType: "agent",
        targetId: engAgent.id,
        configPath: "env.X_API_TOKEN",
        versionSelector: "latest",
        actor: { userId: bobOperator },
      }),
    ).rejects.toMatchObject({ status: 403 });

    await secretsSvc.createBinding({
      companyId: company.id,
      secretId: aliceSecretId,
      targetType: "agent",
      targetId: sharedBot.id,
      configPath: "env.X_API_TOKEN",
      versionSelector: "latest",
      actor: { userId: bobOperator },
    });
  });

  it("gracefully omits restricted secrets on shared-agent boot for unauthorized users while enforcing 403 on direct API reads", async () => {
    const { company, engHuman, aliceOperator, bobOperator, sharedBot } = await seedFixture();
    const secretsSvc = secretService(db);

    const aliceApp = createTestApp(db, boardActor(company.id, aliceOperator, "operator"), (app) => {
      app.use("/api", secretRoutes(db));
    });
    const aliceSecretRes = await request(aliceApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "X_API_TOKEN",
        value: "x_alice_private_token",
        visibility: "private",
        accessMembers: [
          { subjectType: "user", subjectId: bobOperator, accessLevel: "use" },
          { subjectType: "agent", subjectId: sharedBot.id, accessLevel: "use" },
        ],
      })
      .expect(201);
    const aliceSecretId = aliceSecretRes.body.id as string;

    await secretsSvc.createBinding({
      companyId: company.id,
      secretId: aliceSecretId,
      targetType: "agent",
      targetId: sharedBot.id,
      configPath: "env.X_API_TOKEN",
      versionSelector: "latest",
      actor: { userId: aliceOperator },
    });

    const sharedBotRuntimeConfig = {
      env: {
        X_API_TOKEN: { type: "secret_ref", secretId: aliceSecretId, version: "latest" },
        STATIC_VAR: "keep_me",
      },
    };

    const aliceBoot = await secretsSvc.resolveAdapterConfigForRuntime(
      company.id,
      sharedBotRuntimeConfig,
      {
        consumerType: "agent",
        consumerId: sharedBot.id,
        actorType: "agent",
        actorId: sharedBot.id,
        responsibleUserId: aliceOperator,
      },
    );
    expect((aliceBoot.config.env as Record<string, string>).X_API_TOKEN).toBe("x_alice_private_token");

    const bobBoot = await secretsSvc.resolveAdapterConfigForRuntime(
      company.id,
      sharedBotRuntimeConfig,
      {
        consumerType: "agent",
        consumerId: sharedBot.id,
        actorType: "agent",
        actorId: sharedBot.id,
        responsibleUserId: bobOperator,
      },
    );
    expect((bobBoot.config.env as Record<string, string>).X_API_TOKEN).toBe("x_alice_private_token");

    const unauthorizedEngBoot = await secretsSvc.resolveAdapterConfigForRuntime(
      company.id,
      sharedBotRuntimeConfig,
      {
        consumerType: "agent",
        consumerId: sharedBot.id,
        actorType: "agent",
        actorId: sharedBot.id,
        responsibleUserId: engHuman,
      },
    );
    expect((unauthorizedEngBoot.config.env as Record<string, string>).STATIC_VAR).toBe("keep_me");
    expect(unauthorizedEngBoot.config.env as Record<string, unknown>).not.toHaveProperty("X_API_TOKEN");

    const deniedEvents = await db
      .select()
      .from(secretAccessEvents)
      .where(
        and(
          eq(secretAccessEvents.companyId, company.id),
          eq(secretAccessEvents.secretId, aliceSecretId),
          eq(secretAccessEvents.outcome, "not_allowed"),
        ),
      );
    expect(deniedEvents.length).toBeGreaterThanOrEqual(1);

    const [unauthorizedRun] = await db
      .insert(heartbeatRuns)
      .values({
        companyId: company.id,
        agentId: sharedBot.id,
        invocationSource: "on_demand",
        status: "running",
        contextSnapshot: { responsibleUserId: engHuman },
      })
      .returning();
    const sharedBotWithEngApp = createTestApp(
      db,
      agentActor(company.id, sharedBot.id, unauthorizedRun!.id, engHuman),
      (app) => {
        app.use("/api", secretRoutes(db));
      },
    );
    const listedForUnauthorizedRun = await request(sharedBotWithEngApp)
      .get("/api/agents/me/secrets")
      .expect(200);
    expect(
      listedForUnauthorizedRun.body.secrets.some((s: { name: string }) => s.name === "X_API_TOKEN"),
    ).toBe(false);
    await request(sharedBotWithEngApp)
      .post("/api/agents/me/secrets/X_API_TOKEN/value")
      .send({})
      .expect(403);
  });

  it("delivers team-level env bindings with team<agent precedence, revokes on team removal, scopes low-trust pods, invalidates warm-turn fingerprints, and supports orphan cleanup", async () => {
    const {
      company,
      salesTeam,
      salesHuman,
      engHuman,
      aliceOperator,
      salesAgent,
      sharedBot,
    } = await seedFixture();
    const secretsSvc = secretService(db);

    const salesAdminApp = createTestApp(db, boardActor(company.id, salesHuman, "admin"), (app) => {
      app.use("/api", secretRoutes(db));
    });
    const engAdminApp = createTestApp(db, boardActor(company.id, engHuman, "admin"), (app) => {
      app.use("/api", secretRoutes(db));
    });
    const aliceApp = createTestApp(db, boardActor(company.id, aliceOperator, "operator"), (app) => {
      app.use("/api", secretRoutes(db));
    });

    const teamSharedSecretRes = await request(salesAdminApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "TEAM_X_TOKEN",
        value: "team_delivery_secret_v1",
        visibility: "private",
        accessMembers: [{ subjectType: "team", subjectId: salesTeam.id, accessLevel: "use" }],
        teamBindings: [{ teamId: salesTeam.id, envKey: "TEAM_X_TOKEN" }],
      })
      .expect(201);
    const teamSharedSecretId = teamSharedSecretRes.body.id as string;

    const salesRunPrepared = await resolveExecutionRunAdapterConfig({
      db,
      companyId: company.id,
      agentId: salesAgent.id,
      responsibleUserId: salesHuman,
      executionRunConfig: { env: {} },
      projectEnv: null,
      secretsSvc,
    });
    expect(salesRunPrepared.configuredTaskEnvironment.TEAM_X_TOKEN).toBe("team_delivery_secret_v1");

    const salesRunWithAgentOverride = await resolveExecutionRunAdapterConfig({
      db,
      companyId: company.id,
      agentId: salesAgent.id,
      responsibleUserId: salesHuman,
      executionRunConfig: { env: { TEAM_X_TOKEN: "explicit_agent_override" } },
      projectEnv: null,
      secretsSvc,
    });
    expect(salesRunWithAgentOverride.configuredTaskEnvironment.TEAM_X_TOKEN).toBe(
      "explicit_agent_override",
    );

    await db
      .delete(teamMembers)
      .where(
        and(
          eq(teamMembers.companyId, company.id),
          eq(teamMembers.teamId, salesTeam.id),
          eq(teamMembers.subjectType, "agent"),
          eq(teamMembers.subjectId, salesAgent.id),
        ),
      );
    const afterRemovalPrepared = await resolveExecutionRunAdapterConfig({
      db,
      companyId: company.id,
      agentId: salesAgent.id,
      responsibleUserId: salesHuman,
      executionRunConfig: { env: {} },
      projectEnv: null,
      secretsSvc,
    });
    expect(afterRemovalPrepared.configuredTaskEnvironment).not.toHaveProperty("TEAM_X_TOKEN");

    await db.insert(teamMembers).values({
      companyId: company.id,
      teamId: salesTeam.id,
      subjectType: "agent",
      subjectId: salesAgent.id,
      role: "member",
      createdByUserId: salesHuman,
    });

    const openSecretRes = await request(engAdminApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({ name: "OPEN_TOKEN", value: "open_v1", visibility: "open" })
      .expect(201);
    const openBinding = await secretsSvc.createBinding({
      companyId: company.id,
      secretId: openSecretRes.body.id,
      targetType: "agent",
      targetId: salesAgent.id,
      configPath: "env.OPEN_TOKEN",
      versionSelector: "latest",
      actor: { userId: salesHuman },
    });

    const lowTrustBoundary = await loadTeamDerivedLowTrustBoundary(db, {
      companyId: company.id,
      agentId: salesAgent.id,
    });
    expect(lowTrustBoundary).not.toBeNull();
    const teamSecretAccess = await request(salesAdminApp)
      .get(`/api/secrets/${teamSharedSecretId}/access`)
      .expect(200);
    expect(lowTrustBoundary!.allowedSecretBindingIds).toContain(
      teamSecretAccess.body.teamBindings[0].id,
    );
    expect(lowTrustBoundary!.allowedSecretBindingIds).not.toContain(openBinding.id);

    const aliceSecretRes = await request(aliceApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "ALICE_PERSONAL_TOKEN",
        value: "alice_val",
        visibility: "private",
        accessMembers: [{ subjectType: "agent", subjectId: sharedBot.id, accessLevel: "use" }],
      })
      .expect(201);
    const aliceSecretId = aliceSecretRes.body.id as string;
    await secretsSvc.createBinding({
      companyId: company.id,
      secretId: aliceSecretId,
      targetType: "agent",
      targetId: sharedBot.id,
      configPath: "env.ALICE_PERSONAL_TOKEN",
      versionSelector: "latest",
      actor: { userId: aliceOperator },
    });

    const [fpIssue] = await db
      .insert(issues)
      .values({
        companyId: company.id,
        title: "Fingerprint check task",
        status: "todo",
        priority: "medium",
        assigneeAgentId: sharedBot.id,
        responsibleUserId: aliceOperator,
        createdByUserId: aliceOperator,
      })
      .returning();

    const fpBefore = await readWarmTurnPrepareRevisionFingerprint(db, {
      companyId: company.id,
      agentId: sharedBot.id,
      issueId: fpIssue!.id,
    });
    expect(fpBefore).not.toBeNull();

    const addMemberRes = await request(aliceApp)
      .post(`/api/secrets/${aliceSecretId}/access`)
      .send({ subjectType: "user", subjectId: salesHuman, accessLevel: "use" })
      .expect(201);
    const addedSalesMember = addMemberRes.body.members.find(
      (m: { subjectType: string; subjectId: string }) =>
        m.subjectType === "user" && m.subjectId === salesHuman,
    );

    const fpAfterAclChange = await readWarmTurnPrepareRevisionFingerprint(db, {
      companyId: company.id,
      agentId: sharedBot.id,
      issueId: fpIssue!.id,
    });
    expect(fpAfterAclChange!.fingerprint.secretsRev).not.toBe(fpBefore!.fingerprint.secretsRev);

    await request(aliceApp)
      .delete(`/api/secrets/${aliceSecretId}/access/${addedSalesMember.id}`)
      .expect(200);

    await db
      .update(issues)
      .set({ responsibleUserId: engHuman })
      .where(eq(issues.id, fpIssue!.id));
    const fpAfterResponsibleChange = await readWarmTurnPrepareRevisionFingerprint(db, {
      companyId: company.id,
      agentId: sharedBot.id,
      issueId: fpIssue!.id,
    });
    expect(fpAfterResponsibleChange!.fingerprint.issueConfigRev).not.toBe(
      fpAfterAclChange!.fingerprint.issueConfigRev,
    );

    const ephemeralRes = await request(aliceApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "ALICE_TEMP_TOKEN",
        value: "ephemeral_val",
        visibility: "private",
        accessMembers: [{ subjectType: "agent", subjectId: sharedBot.id, accessLevel: "use" }],
      })
      .expect(201);
    await secretsSvc.createBinding({
      companyId: company.id,
      secretId: ephemeralRes.body.id,
      targetType: "agent",
      targetId: sharedBot.id,
      configPath: "env.ALICE_TEMP_TOKEN",
      versionSelector: "latest",
      actor: { userId: aliceOperator },
    });
    await db
      .delete(principalPermissionGrants)
      .where(
        and(
          eq(principalPermissionGrants.companyId, company.id),
          eq(principalPermissionGrants.principalId, aliceOperator),
          eq(principalPermissionGrants.permissionKey, "agent_config:update"),
        ),
      );
    await request(aliceApp).delete(`/api/secrets/${ephemeralRes.body.id}`).expect(200);

    await db
      .update(companyMemberships)
      .set({ status: "suspended" })
      .where(
        and(
          eq(companyMemberships.companyId, company.id),
          eq(companyMemberships.principalType, "user"),
          eq(companyMemberships.principalId, aliceOperator),
        ),
      );

    const suspendedAliceBoot = await secretsSvc.resolveAdapterConfigForRuntime(
      company.id,
      {
        env: {
          ALICE_PERSONAL_TOKEN: { type: "secret_ref", secretId: aliceSecretId, version: "latest" },
        },
      },
      {
        consumerType: "agent",
        consumerId: sharedBot.id,
        actorType: "agent",
        actorId: sharedBot.id,
        responsibleUserId: aliceOperator,
      },
    );
    expect(suspendedAliceBoot.config.env as Record<string, unknown>).not.toHaveProperty(
      "ALICE_PERSONAL_TOKEN",
    );

    await request(engAdminApp)
      .post(`/api/secrets/${aliceSecretId}/rotate`)
      .send({ value: "admin-steal" })
      .expect(404);
    await request(engAdminApp)
      .patch(`/api/secrets/${aliceSecretId}`)
      .send({ visibility: "open" })
      .expect(404);
    const listWithOrphans = await request(engAdminApp)
      .get(`/api/companies/${company.id}/secrets?includeOrphaned=true`)
      .expect(200);
    const orphanedEntry = listWithOrphans.body.find((s: { id: string }) => s.id === aliceSecretId);
    expect(orphanedEntry).toMatchObject({
      id: aliceSecretId,
      isOrphaned: true,
      canManage: false,
      canCleanupOrphan: true,
    });
    await request(engAdminApp)
      .patch(`/api/secrets/${aliceSecretId}`)
      .send({ status: "disabled" })
      .expect(200);
    await request(engAdminApp).delete(`/api/secrets/${aliceSecretId}`).expect(200);
  });

  it("prevents privacy-owner resurrection, syncs ownerTeamId reassignments, enforces team grant checks on PATCH access, serializes concurrent last-manager removals, and purges team bindings on delete", async () => {
    const {
      company,
      salesTeam,
      salesHuman,
      engHuman,
      aliceOperator,
      bobOperator,
    } = await seedFixture();

    const [engTeam] = await db
      .insert(teams)
      .values({
        companyId: company.id,
        name: "Engineering",
        slug: `eng-${randomUUID().slice(0, 6)}`,
        createdByUserId: engHuman,
      })
      .returning();
    await db.insert(teamMembers).values({
      companyId: company.id,
      teamId: engTeam!.id,
      subjectType: "user",
      subjectId: engHuman,
      role: "lead",
      createdByUserId: engHuman,
    });

    const aliceApp = createTestApp(db, boardActor(company.id, aliceOperator, "operator"), (app) => {
      app.use("/api", secretRoutes(db));
    });
    const bobApp = createTestApp(db, boardActor(company.id, bobOperator, "operator"), (app) => {
      app.use("/api", secretRoutes(db));
    });
    const engAdminApp = createTestApp(db, boardActor(company.id, engHuman, "admin"), (app) => {
      app.use("/api", secretRoutes(db));
    });
    const salesAdminApp = createTestApp(db, boardActor(company.id, salesHuman, "admin"), (app) => {
      app.use("/api", secretRoutes(db));
    });

    // 1. Privacy owner removed after adding Bob as co-manager must NOT be resurrected on PATCH /secrets/:id
    const secretRes = await request(aliceApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "HANDOFF_SECRET",
        value: "handoff_v1",
        visibility: "private",
        accessMembers: [
          { subjectType: "user", subjectId: bobOperator, accessLevel: "manage" },
          { subjectType: "user", subjectId: engHuman, accessLevel: "manage" },
        ],
      })
      .expect(201);
    const handoffId = secretRes.body.id as string;

    const initialAccess = await request(bobApp).get(`/api/secrets/${handoffId}/access`).expect(200);
    const aliceMember = initialAccess.body.members.find(
      (m: { subjectType: string; subjectId: string }) => m.subjectType === "user" && m.subjectId === aliceOperator,
    );
    expect(aliceMember).toBeDefined();

    await request(bobApp).delete(`/api/secrets/${handoffId}/access/${aliceMember.id}`).expect(200);
    await request(aliceApp).get(`/api/secrets/${handoffId}/access`).expect(404);

    // Subsequent metadata PATCH by Bob must keep privacyOwnerUserId = null (never resurrecting Alice)
    await request(bobApp)
      .patch(`/api/secrets/${handoffId}`)
      .send({ description: "Bob now owns this" })
      .expect(200);
    await request(aliceApp).get(`/api/secrets/${handoffId}/access`).expect(404);
    const aliceList = await request(aliceApp).get(`/api/companies/${company.id}/secrets`).expect(200);
    expect(aliceList.body.some((s: { id: string }) => s.id === handoffId)).toBe(false);

    // 2. Concurrent removal of the last two managers (Bob and Eng) must serialize and reject one with 409
    const afterAliceRemoved = await request(bobApp).get(`/api/secrets/${handoffId}/access`).expect(200);
    const bobMember = afterAliceRemoved.body.members.find(
      (m: { subjectType: string; subjectId: string }) => m.subjectType === "user" && m.subjectId === bobOperator,
    );
    const engMember = afterAliceRemoved.body.members.find(
      (m: { subjectType: string; subjectId: string }) => m.subjectType === "user" && m.subjectId === engHuman,
    );
    const [resA, resB] = await Promise.all([
      request(bobApp).delete(`/api/secrets/${handoffId}/access/${bobMember.id}`),
      request(engAdminApp).delete(`/api/secrets/${handoffId}/access/${engMember.id}`),
    ]);
    const statuses = [resA.status, resB.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 409]);

    // 3. PATCH /secrets/:id/access/:memberId upgrading a team to manage checks assertTeamGrantAllowed
    // Make salesTeam private-default / low-trust or non-member operator blocked: Bob is NOT in salesTeam!
    const bobPrivateRes = await request(bobApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "BOB_TEAM_TEST",
        value: "bob_v1",
        visibility: "private",
        accessMembers: [{ subjectType: "user", subjectId: salesHuman, accessLevel: "manage" }],
      })
      .expect(201);
    const bobTeamTestId = bobPrivateRes.body.id as string;
    const addedTeamRes = await request(salesAdminApp)
      .post(`/api/secrets/${bobTeamTestId}/access`)
      .send({ subjectType: "team", subjectId: salesTeam.id, accessLevel: "use" })
      .expect(201);
    const salesTeamMember = addedTeamRes.body.members.find(
      (m: { subjectType: string; subjectId: string }) => m.subjectType === "team" && m.subjectId === salesTeam.id,
    );
    // Put a low-trust agent in salesTeam so non-admin Bob is rejected by assertTeamGrantAllowed on PATCH
    const [lowTrustAgent] = await db
      .insert(agents)
      .values({
        companyId: company.id,
        name: "Low Trust Pod Bot",
        role: "engineer",
        status: "idle",
        adapterType: "process",
        permissions: { preset: "low_trust_review" },
      })
      .returning();
    await db.insert(teamMembers).values({
      companyId: company.id,
      teamId: salesTeam.id,
      subjectType: "agent",
      subjectId: lowTrustAgent!.id,
      role: "member",
      createdByUserId: salesHuman,
    });
    await request(bobApp)
      .patch(`/api/secrets/${bobTeamTestId}/access/${salesTeamMember.id}`)
      .send({ accessLevel: "manage" })
      .expect(403);

    // 4. Reassigning ownerTeamId from salesTeam to engTeam removes salesTeam ACL + team binding, and deleting purges team bindings
    const teamOwnedRes = await request(salesAdminApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "TEAM_OWNED_ROTATION",
        value: "team_rot_v1",
        visibility: "private",
        ownerTeamId: salesTeam.id,
        accessMembers: [{ subjectType: "user", subjectId: engHuman, accessLevel: "manage" }],
        teamBindings: [{ teamId: salesTeam.id, envKey: "TEAM_OWNED_ROTATION" }],
      })
      .expect(201);
    const teamOwnedId = teamOwnedRes.body.id as string;

    await request(engAdminApp)
      .patch(`/api/secrets/${teamOwnedId}`)
      .send({ ownerTeamId: engTeam!.id })
      .expect(200);
    // Remove salesHuman's creator grant so salesHuman only had access via salesTeam
    const engViewAfterReassign = await request(engAdminApp).get(`/api/secrets/${teamOwnedId}/access`).expect(200);
    expect(
      engViewAfterReassign.body.members.some(
        (m: { subjectType: string; subjectId: string }) => m.subjectType === "team" && m.subjectId === salesTeam.id,
      ),
    ).toBe(false);
    expect(engViewAfterReassign.body.teamBindings).toHaveLength(0);

    await request(engAdminApp)
      .post(`/api/secrets/${teamOwnedId}/team-bindings`)
      .send({ teamId: engTeam!.id, envKey: "TEAM_OWNED_ROTATION" })
      .expect(201);
    await request(engAdminApp).delete(`/api/secrets/${teamOwnedId}`).expect(200);
    const remainingBindings = await db
      .select()
      .from(companySecretBindings)
      .where(eq(companySecretBindings.secretId, teamOwnedId));
    expect(remainingBindings).toHaveLength(0);
  });

  it("enforces secret ACL & auto-grant on agent config saves, blocks non-admin open proposal escalation, and paginates secret proposals before private-issue filtering", async () => {
    const {
      company,
      engHuman,
      aliceOperator,
      bobOperator,
      engAgent,
      sharedBot,
    } = await seedFixture();
    const agentsSvc = agentService(db);
    const proposalsSvc = createSecretProposalsService(db);

    const aliceApp = createTestApp(db, boardActor(company.id, aliceOperator, "operator"), (app) => {
      app.use("/api", secretRoutes(db));
    });
    const bobApp = createTestApp(db, boardActor(company.id, bobOperator, "operator"), (app) => {
      app.use("/api", secretRoutes(db));
    });

    // 1. Agent configuration save (`agentsSvc.update`) enforces ACL and auto-grants target agent for managers
    const alicePrivateRes = await request(aliceApp)
      .post(`/api/companies/${company.id}/secrets`)
      .send({
        name: "AGENT_SAVE_SECRET",
        value: "agent_save_v1",
        visibility: "private",
        accessMembers: [{ subjectType: "user", subjectId: bobOperator, accessLevel: "use" }],
      })
      .expect(201);
    const alicePrivateId = alicePrivateRes.body.id as string;

    // Non-grantee (engHuman) cannot bind Alice's restricted secret via agent settings save -> concealed 404
    await expect(
      agentsSvc.update(
        sharedBot.id,
        {
          adapterConfig: {
            env: { AGENT_SAVE_SECRET: { type: "secret_ref", secretId: alicePrivateId, version: "latest" } },
          },
        },
        { recordRevision: { createdByUserId: engHuman, source: "patch" } },
      ),
    ).rejects.toMatchObject({ status: 404 });

    // 'use'-only grantee (Bob) cannot bind Alice's restricted secret to an ungranted agent -> 403
    await expect(
      agentsSvc.update(
        sharedBot.id,
        {
          adapterConfig: {
            env: { AGENT_SAVE_SECRET: { type: "secret_ref", secretId: alicePrivateId, version: "latest" } },
          },
        },
        { recordRevision: { createdByUserId: bobOperator, source: "patch" } },
      ),
    ).rejects.toMatchObject({ status: 403 });

    // Manager (Alice) saving sharedBot's adapterConfig auto-grants sharedBot in company_secret_access_members
    await agentsSvc.update(
      sharedBot.id,
      {
        adapterConfig: {
          env: { AGENT_SAVE_SECRET: { type: "secret_ref", secretId: alicePrivateId, version: "latest" } },
        },
      },
      { recordRevision: { createdByUserId: aliceOperator, source: "patch" } },
    );
    const accessAfterSave = await request(aliceApp).get(`/api/secrets/${alicePrivateId}/access`).expect(200);
    expect(
      accessAfterSave.body.members.some(
        (m: { subjectType: string; subjectId: string }) => m.subjectType === "agent" && m.subjectId === sharedBot.id,
      ),
    ).toBe(true);

    // Non-grantee (engHuman) editing unrelated settings on sharedBot while preserving existing restricted secret_ref succeeds
    await agentsSvc.update(
      sharedBot.id,
      {
        adapterConfig: {
          env: {
            AGENT_SAVE_SECRET: { type: "secret_ref", secretId: alicePrivateId, version: "latest" },
            PUBLIC_FLAG: "enabled",
          },
        },
      },
      { recordRevision: { createdByUserId: engHuman, source: "patch" } },
    );

    // 2. Non-admin proposal approval rejects overrides.visibility = 'open' (both direct and cascaded)
    const [aliceIssue] = await db
      .insert(issues)
      .values({
        companyId: company.id,
        title: "Alice task",
        status: "in_progress",
        priority: "medium",
        assigneeAgentId: sharedBot.id,
        responsibleUserId: aliceOperator,
        createdByUserId: aliceOperator,
      })
      .returning();
    const [aliceRun] = await db
      .insert(heartbeatRuns)
      .values({
        companyId: company.id,
        agentId: sharedBot.id,
        invocationSource: "on_demand",
        status: "running",
        responsibleUserId: aliceOperator,
        contextSnapshot: { issueId: aliceIssue!.id, responsibleUserId: aliceOperator },
      })
      .returning();

    const secretProp = await proposalsSvc.createSecret(
      {
        companyId: company.id,
        heartbeatRunId: aliceRun!.id,
        registerForRedaction: () => {},
      },
      {
        name: "PROPOSED_X_TOKEN",
        value: "proposed_secret_material",
        justification: "Need X token",
      },
    );
    const bindingProp = await proposalsSvc.createBinding(
      {
        companyId: company.id,
        heartbeatRunId: aliceRun!.id,
        registerForRedaction: () => {},
      },
      {
        secretProposalId: secretProp.id,
        configPath: "env.PROPOSED_X_TOKEN",
        justification: "Bind proposed X token",
      },
    );

    // Non-admin Alice attempting overrides: { visibility: "open" } must fail with 403 on both direct & cascade!
    await request(aliceApp)
      .post(`/api/companies/${company.id}/secret-proposals/${secretProp.id}/approve`)
      .send({ overrides: { visibility: "open" } })
      .expect(403);
    await request(aliceApp)
      .post(`/api/companies/${company.id}/secret-proposals/${bindingProp.id}/approve`)
      .send({ cascade: true, overrides: { visibility: "open" } })
      .expect(403);

    // Non-admin Alice approving without visibility override creates a restricted (private) secret
    const approvedRes = await request(aliceApp)
      .post(`/api/companies/${company.id}/secret-proposals/${secretProp.id}/approve`)
      .send({})
      .expect(200);
    const [createdFromProposal] = await db
      .select()
      .from(companySecrets)
      .where(eq(companySecrets.id, approvedRes.body.createdSecretId));
    expect(createdFromProposal?.visibility).toBe("private");
    expect(createdFromProposal?.scope).toBe("restricted");

    // 3. Board secret-proposals pagination filters unreadable private issues BEFORE limit/offset
    const [engPrivateIssue] = await db
      .insert(issues)
      .values({
        companyId: company.id,
        title: "Eng private secret issue",
        status: "in_progress",
        priority: "medium",
        visibility: "private",
        assigneeAgentId: engAgent.id,
        responsibleUserId: engHuman,
        createdByUserId: engHuman,
      })
      .returning();
    const [engPrivateRun] = await db
      .insert(heartbeatRuns)
      .values({
        companyId: company.id,
        agentId: engAgent.id,
        invocationSource: "on_demand",
        status: "running",
        responsibleUserId: engHuman,
        contextSnapshot: { issueId: engPrivateIssue!.id, responsibleUserId: engHuman },
      })
      .returning();

    for (let i = 0; i < 3; i += 1) {
      await proposalsSvc.createSecret(
        {
          companyId: company.id,
          heartbeatRunId: engPrivateRun!.id,
          registerForRedaction: () => {},
        },
        {
          name: `ENG_PRIVATE_PROP_${i}`,
          value: `private_val_${i}`,
          justification: "Private issue proposal",
        },
      );
    }

    // Bob cannot read engPrivateIssue, but CAN read aliceIssue's pending bindingProp!
    // Even with limit=1 (where the 3 newest rows in DB are engPrivateIssue's proposals!),
    // pre-pagination filtering must return bindingProp on page 1 instead of an empty page!
    const bobProposalsPage = await request(bobApp)
      .get(`/api/companies/${company.id}/secret-proposals?status=pending&limit=1&offset=0`)
      .expect(200);
    expect(bobProposalsPage.body).toHaveLength(1);
    expect(bobProposalsPage.body[0].id).toBe(bindingProp.id);
    expect(bobProposalsPage.headers["x-next-offset"]).toBeUndefined();
  });
});
