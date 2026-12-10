#!/usr/bin/env python3
"""Unit tests for container_image_matrix.py's pure classification logic."""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("container_image_matrix.py")
spec = importlib.util.spec_from_file_location("container_image_matrix", SCRIPT)
assert spec is not None and spec.loader is not None
matrix = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = matrix
spec.loader.exec_module(matrix)

ALL_IMAGES = {image.key for image in matrix.IMAGES}
ALL_MODULES = {module.key for module in matrix.HAPROXY_MODULES}


class ImpactedImagesTests(unittest.TestCase):
    def impacted(self, files, workflow="ci"):
        return set(matrix.impacted_images(files, workflow))

    def test_docs_only_change_impacts_nothing(self):
        self.assertEqual(self.impacted(["README.md"]), set())
        self.assertEqual(self.impacted(["docs/deployment.md", "AGENTS.md"]), set())

    def test_backend_inputs_impact_api_only(self):
        cases = [
            "requirements.txt",
            "backend/Dockerfile",
            "backend/entrypoint.sh",
            "backend/app/main.py",
            "shared/example.py",
            "mcp-gateway/upstream.py",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"api"})

    def test_backend_tests_do_not_impact_api_image(self):
        self.assertEqual(self.impacted(["backend/tests/api/test_example.py"]), set())

    def test_frontend_inputs_impact_frontend_only(self):
        cases = [
            "frontend/Dockerfile",
            "frontend/.dockerignore",
            "frontend/package.json",
            "frontend/package-lock.json",
            "frontend/src/App.tsx",
            "frontend/public/locales/en/pages.json",
            "frontend/nginx.conf",
            "frontend/entrypoint.sh",
            "frontend/vite.config.ts",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"frontend"})

    def test_frontend_ignored_files_impact_nothing(self):
        cases = [
            "frontend/vitest.config.ts",
            "frontend/src/test-setup.ts",
            "frontend/src/vitest-globals.d.ts",
            "frontend/src/foo.test.tsx",
            "frontend/src/pages/foo.test.ts",
            "frontend/src/pages/__tests__/Dashboard.test.tsx",
            "frontend/dist/bundle.js",
            "frontend/node_modules/pkg/index.js",
            "frontend/README.md",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), set())

    def test_haproxy_inputs_impact_corex_only(self):
        cases = [
            "haproxy/Dockerfile",
            "haproxy/module.Dockerfile",
            "haproxy/entrypoint.sh",
            "haproxy/keepalived_notify.sh",
            "haproxy/lua/ja4.lua",
            "haproxy/lua/acme.lua",
            "haproxy/lua/risk_score.lua",
            "haproxy/lua/captcha_ctx.lua",
            "haproxy/api-armor/graphql/src/lib.rs",
            "haproxy/geoip2/Cargo.lock",
            "haproxy/compression/lua/compress.lua",
            "haproxy/resp_transform/lua/resp_transform.lua",
            "haproxy/img_2_webp/lua/img_2_webp.lua",
            "haproxy/req_fp/src/lib.rs",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"corex"})

    def test_haproxy_non_image_files_impact_nothing(self):
        cases = [
            "haproxy/haproxy.cfg",
            "haproxy/lua/req_fp.lua",
            "haproxy/lua/req_fp copy.lua",
            "haproxy/compression/README.md",
            "haproxy/geoip2/LICENSE",
            "haproxy/img_2_webp/tests/test_conversion.rs",
            "haproxy/req_fp/lua/req_fp.lua",
            "haproxy/disk_cache/src/lib.rs",
            "haproxy/page-protect-beacon.js",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), set())

    def test_mcp_gateway_rs_inputs_impact_gateway_only(self):
        cases = [
            "mcp-gateway-rs/Dockerfile",
            "mcp-gateway-rs/.dockerignore",
            "mcp-gateway-rs/Cargo.toml",
            "mcp-gateway-rs/Cargo.lock",
            "mcp-gateway-rs/crates/proxy/src/lib.rs",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"mcp-gateway-rs"})

    def test_mcp_gateway_rs_ignored_files_impact_nothing(self):
        self.assertEqual(self.impacted(["mcp-gateway-rs/CUTOVER.md"]), set())
        self.assertEqual(self.impacted(["mcp-gateway-rs/target/release/mcp-gateway"]), set())

    def test_mcp_server_inputs_impact_mcp_server_only(self):
        self.assertEqual(self.impacted(["mcp-server/server.py"]), {"mcp-server"})
        self.assertEqual(self.impacted(["mcp-server/Dockerfile"]), {"mcp-server"})
        self.assertEqual(self.impacted(["mcp-server/requirements.txt"]), {"mcp-server"})

    def test_root_dockerignore_impacts_root_context_images(self):
        self.assertEqual(self.impacted([".dockerignore"]), {"api", "corex", "mcp-server"})

    def test_multiple_impacts_are_union(self):
        self.assertEqual(
            self.impacted(["backend/app/main.py", "frontend/src/App.tsx"]),
            {"api", "frontend"},
        )

    def test_none_fails_closed_to_all_images(self):
        self.assertEqual(self.impacted(None), ALL_IMAGES)

    def test_ci_workflow_change_impacts_all_only_for_ci(self):
        self.assertEqual(self.impacted([".github/workflows/ci.yml"], "ci"), ALL_IMAGES)
        self.assertEqual(self.impacted([".github/workflows/ci.yml"], "publish"), set())

    def test_publish_workflow_change_impacts_all_only_for_publish(self):
        self.assertEqual(self.impacted([".github/workflows/publish-images.yml"], "publish"), ALL_IMAGES)
        self.assertEqual(self.impacted([".github/workflows/publish-images.yml"], "ci"), set())

    def test_classifier_change_impacts_all_in_both_workflows(self):
        self.assertEqual(self.impacted(["scripts/container_image_matrix.py"], "ci"), ALL_IMAGES)
        self.assertEqual(self.impacted(["scripts/container_image_matrix.py"], "publish"), ALL_IMAGES)


class ImpactedModulesTests(unittest.TestCase):
    def impacted(self, files, workflow="ci"):
        return set(matrix.impacted_modules(files, workflow))

    def test_docs_only_change_impacts_no_modules(self):
        self.assertEqual(self.impacted(["README.md", "docs/deployment.md"]), set())

    def test_module_source_impacts_only_its_own_module(self):
        cases = {
            "haproxy/geoip2/src/lib.rs": {"mod-geoip2"},
            "haproxy/geoip2/Cargo.lock": {"mod-geoip2"},
            "haproxy/compression/module/src/lib.rs": {"mod-compression"},
            "haproxy/resp_transform/src/lib.rs": {"mod-resp-transform"},
            "haproxy/api-armor/graphql/src/lib.rs": {"mod-api-armor"},
            "haproxy/img_2_webp/src/lib.rs": {"mod-img-2-webp"},
            "haproxy/req_fp/module/src/lib.rs": {"mod-req-fp"},
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), expected)

    def test_module_lua_loaders_impact_corex_but_not_module_artifacts(self):
        cases = [
            "haproxy/compression/lua/compress.lua",
            "haproxy/resp_transform/lua/resp_transform.lua",
            "haproxy/img_2_webp/lua/img_2_webp.lua",
            "haproxy/req_fp/lua/req_fp.lua",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), set())

    def test_module_non_build_files_impact_no_modules(self):
        cases = [
            "haproxy/geoip2/README.md",
            "haproxy/geoip2/LICENSE",
            "haproxy/img_2_webp/tests/test_conversion.rs",
            "haproxy/disk_cache/src/lib.rs",
            "haproxy/haproxy.cfg",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), set())

    def test_module_dockerfile_impacts_all_modules(self):
        self.assertEqual(self.impacted(["haproxy/module.Dockerfile"]), ALL_MODULES)

    def test_haproxy_dockerfile_impacts_no_modules(self):
        self.assertEqual(self.impacted(["haproxy/Dockerfile"]), set())

    def test_root_dockerignore_impacts_all_modules(self):
        self.assertEqual(self.impacted([".dockerignore"]), ALL_MODULES)

    def test_pipeline_inputs_impact_all_modules(self):
        self.assertEqual(self.impacted(["scripts/container_image_matrix.py"], "ci"), ALL_MODULES)
        self.assertEqual(self.impacted([".github/workflows/publish-images.yml"], "publish"), ALL_MODULES)
        self.assertEqual(self.impacted([".github/workflows/publish-images.yml"], "ci"), set())

    def test_none_fails_closed_to_all_modules(self):
        self.assertEqual(self.impacted(None), ALL_MODULES)

    def test_two_modules_from_one_change(self):
        self.assertEqual(
            self.impacted(["haproxy/geoip2/src/lib.rs", "haproxy/req_fp/Cargo.toml"]),
            {"mod-geoip2", "mod-req-fp"},
        )


class ModuleMatrixRowsTests(unittest.TestCase):
    def test_no_impacts_builds_nothing_and_copies_everything(self):
        build_rows, publish_rows = matrix.module_matrix_rows([])
        self.assertEqual(build_rows, [])
        self.assertEqual(len(publish_rows), len(matrix.HAPROXY_MODULES))
        self.assertEqual({row["action"] for row in publish_rows}, {"copy"})

    def test_impacted_module_rows_are_build_and_others_copy(self):
        build_rows, publish_rows = matrix.module_matrix_rows(["mod-geoip2"])
        self.assertEqual([row["name"] for row in build_rows], ["mod-geoip2"])
        actions = {row["name"]: row["action"] for row in publish_rows}
        self.assertEqual(actions["mod-geoip2"], "build")
        self.assertEqual(actions["mod-req-fp"], "copy")

    def test_module_rows_contain_build_metadata(self):
        build_rows, _ = matrix.module_matrix_rows(["mod-api-armor"])
        row = build_rows[0]
        self.assertEqual(row["image"], "corex-haproxy-mod-api-armor")
        self.assertEqual(row["context"], ".")
        self.assertEqual(row["file"], "haproxy/module.Dockerfile")
        self.assertEqual(row["module"], "api-armor")
        self.assertEqual(row["module_pkg"], "haproxy-api-armor-module")


class MatrixRowsTests(unittest.TestCase):
    def test_no_impacts_builds_nothing_and_copies_everything(self):
        build_rows, publish_rows = matrix.matrix_rows([])
        self.assertEqual(build_rows, [])
        self.assertEqual(len(publish_rows), len(matrix.IMAGES))
        self.assertEqual({row["action"] for row in publish_rows}, {"copy"})

    def test_impacted_rows_are_build_and_others_copy(self):
        build_rows, publish_rows = matrix.matrix_rows(["api", "corex"])
        self.assertEqual([row["name"] for row in build_rows], ["api", "corex"])
        actions = {row["name"]: row["action"] for row in publish_rows}
        self.assertEqual(actions["api"], "build")
        self.assertEqual(actions["corex"], "build")
        self.assertEqual(actions["frontend"], "copy")
        self.assertEqual(actions["mcp-gateway-rs"], "copy")
        self.assertEqual(actions["mcp-server"], "copy")

    def test_matrix_rows_contain_build_metadata(self):
        build_rows, publish_rows = matrix.matrix_rows(["frontend"])
        row = build_rows[0]
        self.assertEqual(row["image"], "corex-frontend")
        self.assertEqual(row["context"], "frontend")
        self.assertEqual(row["file"], "frontend/Dockerfile")
        self.assertIn("context", publish_rows[1])
        self.assertIn("file", publish_rows[1])

    def test_corex_publish_row_carries_module_image_build_args(self):
        _, publish_rows = matrix.matrix_rows(["corex"], module_tag="0123456789ab")
        corex_row = next(row for row in publish_rows if row["name"] == "corex")
        args = dict(
            line.split("=", 1) for line in corex_row["build_args"].splitlines()
        )
        self.assertEqual(
            args["GEOIP2_MODULE_IMAGE"],
            "ghcr.io/ne4u/corex-haproxy-mod-geoip2:0123456789ab",
        )
        self.assertEqual(
            args["REQ_FP_MODULE_IMAGE"],
            "ghcr.io/ne4u/corex-haproxy-mod-req-fp:0123456789ab",
        )
        self.assertEqual(len(args), len(matrix.HAPROXY_MODULES))

    def test_non_corex_publish_rows_have_no_build_args(self):
        _, publish_rows = matrix.matrix_rows(["api"], module_tag="0123456789ab")
        for row in publish_rows:
            if row["name"] != "corex":
                self.assertNotIn("build_args", row)


if __name__ == "__main__":
    unittest.main(verbosity=2)
