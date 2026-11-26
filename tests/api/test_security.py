"""
CyberSentinel — API Authentication, RBAC, Size & Rate-Limit Security Tests (H07)
"""

import json
import pytest
from fastapi.testclient import TestClient

from app.api.security import RequestBodySizeLimitMiddleware, SlidingWindowRateLimiter
from app.api.security_config import ApiSecurityConfig
from app.common.enums import IncidentStatus, RiskLevel
from app.main import create_app
from app.models.incident import Incident
from app.persistence.database import DatabaseManager
from app.persistence.repositories.event_repo import EventRepository
from app.persistence.repositories.incident_repo import IncidentRepository
from tests.api.conftest import TEST_OPERATOR_KEY, TEST_READER_KEY


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestApiConfigValidation:
    def test_rejects_short_placeholder_and_duplicate_keys(self):
        with pytest.raises(ValueError):
            ApiSecurityConfig(reader_keys=("short",))
        with pytest.raises(ValueError):
            ApiSecurityConfig(operator_keys=("change-me-in-production",))
        with pytest.raises(ValueError):
            ApiSecurityConfig(
                reader_keys=("shared-high-entropy-key-1234",),
                operator_keys=("shared-high-entropy-key-1234",),
            )

    def test_unconfigured_api_fails_closed_with_503(self, api_db: DatabaseManager):
        app = create_app(db_manager=api_db, security_config=ApiSecurityConfig())
        with TestClient(app) as tc:
            # /health remains public readiness-only
            health = tc.get("/health")
            assert health.status_code == 200
            assert "reader_keys" not in health.text
            assert "operator_keys" not in health.text

            for method, path in (
                ("GET", "/api/v1/events"),
                ("GET", "/api/v1/audit"),
                ("GET", "/api/v1/containment"),
                ("POST", "/api/v1/events"),
                ("PATCH", "/api/v1/incidents/inc-1/status"),
            ):
                res = tc.request(method, path)
                assert res.status_code == 503
                assert res.json()["error"] == "SecurityNotConfigured"


class TestAuthAndRbac:
    def test_missing_and_invalid_keys_return_401_across_all_v1_routes(
        self, api_db: DatabaseManager
    ):
        app = create_app(
            db_manager=api_db,
            security_config=ApiSecurityConfig(
                reader_keys=(TEST_READER_KEY,),
                operator_keys=(TEST_OPERATOR_KEY,),
                invalid_auth_rate_limit_per_minute=100,
            ),
        )
        with TestClient(app) as anon_client:
            for method, path in (
                ("GET", "/api/v1/events"),
                ("GET", "/api/v1/events/"),
                ("GET", "/api/v1/signals"),
                ("GET", "/api/v1/incidents"),
                ("GET", "/api/v1/analysis/risk"),
                ("GET", "/api/v1/containment"),
                ("GET", "/api/v1/audit"),
                ("GET", "/api/v1/nonexistent-path"),
                ("POST", "/api/v1/events"),
                ("POST", "/api/v1/events/batch"),
                ("PATCH", "/api/v1/incidents/inc-1/status"),
            ):
                res_missing = anon_client.request(method, path)
                assert res_missing.status_code == 401
                assert TEST_OPERATOR_KEY not in res_missing.text
                assert TEST_READER_KEY not in res_missing.text

                bad_key = "wrong-invalid-key-value-9999"
                res_bad = anon_client.request(method, path, headers={"X-API-Key": bad_key})
                assert res_bad.status_code == 401
                assert bad_key not in res_bad.text

    def test_reader_can_read_but_cannot_write(
        self, reader_client: TestClient, incident_repo: IncidentRepository
    ):
        incident_repo.save(
            Incident(
                incident_id="inc-rbac-1",
                severity=RiskLevel.MEDIUM,
                status=IncidentStatus.OPEN,
                source_id="agent-research",
            )
        )
        assert reader_client.get("/api/v1/events").status_code == 200
        assert reader_client.get("/api/v1/audit").status_code == 200
        assert reader_client.get("/api/v1/containment").status_code == 200

        ev_payload = {
            "source_id": "agent-research",
            "target_id": "tool-search",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "INVOKE",
        }
        assert reader_client.post("/api/v1/events", json=ev_payload).status_code == 403
        assert reader_client.post("/api/v1/events/batch", json=[ev_payload]).status_code == 403
        assert (
            reader_client.patch(
                "/api/v1/incidents/inc-rbac-1/status",
                json={"status": "RESOLVED"},
            ).status_code
            == 403
        )

    def test_key_rotation_revokes_old_key(self, api_db: DatabaseManager):
        new_op_key = "rotated-operator-key-0002"
        app = create_app(
            db_manager=api_db,
            security_config=ApiSecurityConfig(operator_keys=(new_op_key,)),
        )
        with TestClient(app) as tc:
            assert (
                tc.get("/api/v1/events", headers={"X-API-Key": TEST_OPERATOR_KEY}).status_code
                == 401
            )
            assert tc.get("/api/v1/events", headers={"X-API-Key": new_op_key}).status_code == 200

    def test_two_operator_keys_produce_distinct_nonsecret_audit_actors_and_rotation(
        self, tmp_path
    ):
        from app.persistence.config import PersistenceConfig

        op_key_1 = "operator-key-alpha-0001"
        op_key_2 = "operator-key-beta-0002"
        db = DatabaseManager(PersistenceConfig(db_path=str(tmp_path / "op_audit.db"), journal_mode="DELETE"))
        cfg = ApiSecurityConfig(
            operator_keys=(op_key_1, op_key_2),
            key_labels={op_key_1: "ops-primary"},
        )
        app = create_app(db_manager=db, security_config=cfg)
        with TestClient(app) as tc:
            IncidentRepository(db).save(
                Incident(
                    incident_id="inc-op-distinct",
                    severity=RiskLevel.HIGH,
                    status=IncidentStatus.OPEN,
                    source_id="agent-research",
                )
            )
            assert (
                tc.patch(
                    "/api/v1/incidents/inc-op-distinct/status",
                    json={"status": "INVESTIGATING"},
                    headers={"X-API-Key": op_key_1},
                ).status_code
                == 200
            )
            assert (
                tc.patch(
                    "/api/v1/incidents/inc-op-distinct/status",
                    json={"status": "RESOLVED"},
                    headers={"X-API-Key": op_key_2},
                ).status_code
                == 200
            )
            audit_records = tc.get(
                "/api/v1/audit?entity_id=inc-op-distinct",
                headers={"X-API-Key": op_key_1},
            ).json()
            assert len(audit_records) == 2
            actors = [r["actor_id"] for r in audit_records]
            assert actors[0] == "api-key:operator:ops-primary"
            assert actors[1].startswith("api-key:operator:")
            assert actors[0] != actors[1]
            for raw_secret in (op_key_1, op_key_2):
                assert raw_secret not in str(audit_records)

        # Rotate: reopen same SQLite file, revoke op_key_1, retain op_key_2
        db_rotated = DatabaseManager(PersistenceConfig(db_path=str(tmp_path / "op_audit.db"), journal_mode="DELETE"))
        cfg_rotated = ApiSecurityConfig(operator_keys=(op_key_2,))
        app_rotated = create_app(db_manager=db_rotated, security_config=cfg_rotated)
        with TestClient(app_rotated) as tc2:
            assert tc2.get("/api/v1/audit", headers={"X-API-Key": op_key_1}).status_code == 401
            assert tc2.get("/api/v1/audit", headers={"X-API-Key": op_key_2}).status_code == 200

    def test_docs_disabled_by_default_and_no_secrets_when_enabled(self, tmp_path):
        from app.persistence.config import PersistenceConfig

        db1 = DatabaseManager(PersistenceConfig(db_path=str(tmp_path / "closed.db"), journal_mode="DELETE"))
        app_closed = create_app(
            db_manager=db1,
            security_config=ApiSecurityConfig(operator_keys=(TEST_OPERATOR_KEY,)),
        )
        with TestClient(app_closed) as tc:
            assert tc.get("/docs").status_code == 404
            assert tc.get("/openapi.json").status_code == 404

        db2 = DatabaseManager(PersistenceConfig(db_path=str(tmp_path / "open.db"), journal_mode="DELETE"))
        app_open = create_app(
            db_manager=db2,
            security_config=ApiSecurityConfig(
                operator_keys=(TEST_OPERATOR_KEY,),
                expose_docs=True,
            ),
        )
        with TestClient(app_open) as tc:
            schema_res = tc.get("/openapi.json")
            assert schema_res.status_code == 200
            assert TEST_OPERATOR_KEY not in schema_res.text
            # OpenAPI exposure does not bypass auth on data routes
            assert tc.get("/api/v1/events").status_code == 401


class TestPayloadAndBatchLimits:
    def test_single_event_byte_limit_enforced_with_zero_writes(
        self, api_db: DatabaseManager, event_repo: EventRepository
    ):
        cfg = ApiSecurityConfig(
            operator_keys=(TEST_OPERATOR_KEY,),
            single_event_max_bytes=1024,
        )
        app = create_app(db_manager=api_db, security_config=cfg)
        with TestClient(app, headers={"X-API-Key": TEST_OPERATOR_KEY}) as tc:
            small_payload = {
                "source_id": "agent-research",
                "target_id": "tool-search",
                "source_type": "AGENT",
                "target_type": "TOOL",
                "action": "READ",
            }
            assert tc.post("/api/v1/events", json=small_payload).status_code == 201
            count_before = event_repo.count()

            oversized_payload = {**small_payload, "parameters": {"blob": "A" * 1500}}
            res = tc.post("/api/v1/events", json=oversized_payload)
            assert res.status_code == 413
            assert res.json()["error"] == "PayloadTooLarge"
            assert event_repo.count() == count_before

    @pytest.mark.asyncio
    async def test_streamed_chunked_body_without_content_length_enforces_413(self):
        called_downstream = False

        async def dummy_app(scope, receive, send):
            nonlocal called_downstream
            called_downstream = True
            while True:
                msg = await receive()
                if not msg.get("more_body", False):
                    break

        cfg = ApiSecurityConfig(
            operator_keys=(TEST_OPERATOR_KEY,),
            single_event_max_bytes=1024,
        )
        mw = RequestBodySizeLimitMiddleware(dummy_app, cfg)
        chunks = [
            {"type": "http.request", "body": b"x" * 600, "more_body": True},
            {"type": "http.request", "body": b"y" * 600, "more_body": False},
        ]

        async def fake_receive():
            return chunks.pop(0) if chunks else {"type": "http.request", "body": b"", "more_body": False}

        sent = []

        async def fake_send(msg):
            sent.append(msg)

        scope = {"type": "http", "method": "POST", "path": "/api/v1/events", "headers": []}
        await mw(scope, fake_receive, fake_send)
        assert sent[0]["status"] == 413
        body = json.loads(sent[1]["body"].decode("utf-8"))
        assert body["error"] == "PayloadTooLarge"

    def test_batch_item_count_boundaries_and_zero_partial_writes(
        self, api_db: DatabaseManager, event_repo: EventRepository
    ):
        cfg = ApiSecurityConfig(
            operator_keys=(TEST_OPERATOR_KEY,),
            max_batch_items=3,
        )
        app = create_app(db_manager=api_db, security_config=cfg)
        item = {
            "source_id": "agent-research",
            "target_id": "tool-search",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "READ",
        }
        with TestClient(app, headers={"X-API-Key": TEST_OPERATOR_KEY}) as tc:
            assert tc.post("/api/v1/events/batch", json=[]).status_code == 422
            assert tc.post("/api/v1/events/batch", json=[item]).status_code == 201
            assert tc.post("/api/v1/events/batch", json=[item, item, item]).status_code == 201
            count_before = event_repo.count()

            # max + 1 must be rejected with 0 writes
            assert tc.post("/api/v1/events/batch", json=[item] * 4).status_code == 422
            assert event_repo.count() == count_before

    def test_configurable_max_batch_items_above_100_enforced_accurately(
        self, tmp_path
    ):
        from app.persistence.config import PersistenceConfig

        db = DatabaseManager(PersistenceConfig(db_path=str(tmp_path / "batch120.db"), journal_mode="DELETE"))
        cfg = ApiSecurityConfig(
            operator_keys=(TEST_OPERATOR_KEY,),
            max_batch_items=120,
            batch_event_max_bytes=524_288,
        )
        app = create_app(db_manager=db, security_config=cfg)
        item = {
            "source_id": "agent-research",
            "target_id": "tool-search",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "READ",
        }
        with TestClient(app, headers={"X-API-Key": TEST_OPERATOR_KEY}) as tc:
            assert tc.post("/api/v1/events/batch", json=[item] * 120).status_code == 201
            assert EventRepository(db).count() == 120
            assert tc.post("/api/v1/events/batch", json=[item] * 121).status_code == 422
            assert EventRepository(db).count() == 120


class TestRateLimiting:
    def test_authenticated_and_invalid_key_rate_limits_with_fake_clock(
        self, api_db: DatabaseManager, event_repo: EventRepository
    ):
        clock = FakeClock()
        cfg = ApiSecurityConfig(
            reader_keys=(TEST_READER_KEY,),
            operator_keys=(TEST_OPERATOR_KEY,),
            read_rate_limit_per_minute=2,
            write_rate_limit_per_minute=2,
            invalid_auth_rate_limit_per_minute=2,
            rate_limit_window_seconds=60,
            max_rate_limiter_buckets=16,
        )
        limiter = SlidingWindowRateLimiter(
            window_seconds=cfg.rate_limit_window_seconds,
            max_buckets=cfg.max_rate_limiter_buckets,
            clock=clock,
        )
        app = create_app(db_manager=api_db, security_config=cfg, rate_limiter=limiter)
        ev = {
            "source_id": "agent-research",
            "target_id": "tool-search",
            "source_type": "AGENT",
            "target_type": "TOOL",
            "action": "READ",
        }
        with TestClient(app) as tc:
            # Operator write limit: 2 allowed, 3rd returns 429 with Retry-After and no DB write
            assert tc.post("/api/v1/events", json=ev, headers={"X-API-Key": TEST_OPERATOR_KEY}).status_code == 201
            assert tc.post("/api/v1/events", json=ev, headers={"X-API-Key": TEST_OPERATOR_KEY}).status_code == 201
            count_before = event_repo.count()
            res_429 = tc.post("/api/v1/events", json=ev, headers={"X-API-Key": TEST_OPERATOR_KEY})
            assert res_429.status_code == 429
            assert int(res_429.headers["Retry-After"]) >= 1
            assert event_repo.count() == count_before

            # Invalid-key flood: 2x 401, 3rd returns 429 even if X-Forwarded-For is spoofed
            assert tc.get("/api/v1/events", headers={"X-API-Key": "bad-key-111111111111", "X-Forwarded-For": "1.2.3.4"}).status_code == 401
            assert tc.get("/api/v1/events", headers={"X-API-Key": "bad-key-111111111111", "X-Forwarded-For": "5.6.7.8"}).status_code == 401
            res_unauth_429 = tc.get("/api/v1/events", headers={"X-API-Key": "bad-key-111111111111", "X-Forwarded-For": "9.10.11.12"})
            assert res_unauth_429.status_code == 429
            assert int(res_unauth_429.headers["Retry-After"]) >= 1

            # Advance clock past window: limits reset cleanly
            clock.advance(61.0)
            assert tc.post("/api/v1/events", json=ev, headers={"X-API-Key": TEST_OPERATOR_KEY}).status_code == 201

    def test_rate_limiter_evicts_oldest_buckets_when_bounded(self):
        clock = FakeClock()
        limiter = SlidingWindowRateLimiter(window_seconds=60, max_buckets=16, clock=clock)
        for i in range(32):
            limiter.check_and_record(f"bucket-{i}", limit=5)
        assert len(limiter._buckets) == 16
