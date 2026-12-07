from stackship.compose import (
    LOCAL_ORIGIN,
    dump_stack,
    generate_stack,
    is_bind,
    published_ports,
    resolve_variables,
    split_volume,
)


def test_build_services_get_versioned_images_and_external_images_are_kept(project):
    cfg = project({"services": {"web": {"build": ".", "pull_policy": "build"}, "db": {"image": "postgres:16"}}})
    a = generate_stack(cfg)
    assert a["built"] == {"web": "my-app-web"}
    assert a["external"] == {"db": "postgres:16"}
    web = a["stack"]["services"]["web"]
    assert web["image"] == "my-app-web:${DEPLOY_TAG}"
    assert "build" not in web and "pull_policy" not in web
    assert list(web)[0] == "image"


def test_env_file_becomes_stack_variables(project):
    cfg = project(
        {"services": {"api": {"image": "api", "env_file": ".env.api", "environment": {"MODE": "prod"}}}},
        {".env.api": "SECRET=dev-value\nexport QUOTED='a b'\n# comment\n"},
    )
    a = generate_stack(cfg)
    env = a["stack"]["services"]["api"]["environment"]
    assert env == {"MODE": "prod", "SECRET": "${SECRET}", "QUOTED": "${QUOTED}"}
    assert "env_file" not in a["stack"]["services"]["api"]
    assert a["env_file_values"] == {"SECRET": "dev-value", "QUOTED": "a b"}
    assert set(a["vars"]) == {"SECRET", "QUOTED"}


def test_relative_folder_bind_becomes_named_volume(project):
    cfg = project({"services": {"db": {"image": "pg", "volumes": ["./data:/var/lib/data:rw"]}}}, {"data": None})
    a = generate_stack(cfg)
    assert a["stack"]["services"]["db"]["volumes"] == ["db_var-lib-data:/var/lib/data:rw"]
    assert "db_var-lib-data" in a["stack"]["volumes"]
    assert any("starts empty" in w for w in a["warnings"])


def test_file_bind_mount_is_an_error(project):
    cfg = project({"services": {"web": {"image": "nginx", "volumes": ["./nginx.conf:/etc/nginx/nginx.conf:ro"]}}},
                  {"nginx.conf": "x"})
    a = generate_stack(cfg)
    assert any("FILE" in e for e in a["errors"])


def test_bind_mount_policies(project):
    compose = {"services": {"db": {"image": "pg", "volumes": ["./data:/data"]}}}
    cfg = project(compose, {"data": None, "stackship.json": '{"bind_mounts": "keep"}'})
    assert generate_stack(cfg)["stack"]["services"]["db"]["volumes"] == ["./data:/data"]
    cfg = project(compose, {"stackship.json": '{"bind_mounts": "error"}'})
    assert generate_stack(cfg)["errors"]


def test_wsl_path_warning(project):
    cfg = project({"services": {"x": {"image": "x", "volumes": ["/mnt/c/Users/me:/data"]}}})
    assert any("WSL" in w for w in generate_stack(cfg)["warnings"])


def test_profiles_one_shot_and_skipped_services(project):
    cfg = project(
        {"services": {
            "api": {"build": ".", "ports": ["8000:8000"], "restart": "unless-stopped", "depends_on": ["adminer", "db"]},
            "db": {"image": "pg", "restart": "always"},
            "migrate": {"build": ".", "restart": "no"},
            "tool": {"image": "busybox", "profiles": ["dev"], "ports": ["9999:9999"]},
            "adminer": {"image": "adminer"},
        }},
        {"stackship.json": '{"skip_services": ["adminer"]}'},
    )
    a = generate_stack(cfg)
    assert "adminer" not in a["stack"]["services"]
    assert a["stack"]["services"]["api"]["depends_on"] == ["db"]
    assert a["with_profile"] == {"tool"}
    assert "migrate" in a["one_shot"] and "api" not in a["one_shot"]
    assert a["ports"] == {"api": [("", 8000)]}


def test_restart_no_parsed_as_boolean_is_restored(project):
    cfg = project({"services": {"init": {"image": "x", "restart": False}}})
    a = generate_stack(cfg)
    assert a["stack"]["services"]["init"]["restart"] == "no"
    assert "init" in a["one_shot"]


def test_configs_and_secrets_with_files_are_errors(project):
    cfg = project({"services": {"x": {"image": "x"}}, "configs": {"c": {"file": "./c.conf"}},
                   "secrets": {"s": {"external": True}}})
    errors = generate_stack(cfg)["errors"]
    assert len(errors) == 1 and "configs.c" in errors[0]


def test_service_without_build_or_image(project):
    cfg = project({"services": {"x": {"command": "true"}}})
    assert generate_stack(cfg)["errors"]


def test_variables_with_defaults_are_optional(project):
    cfg = project({"services": {"a": {"image": "app:${TAG:-1}",
                                      "environment": {"URL": "${URL:?required}", "P": "$PLAIN", "D": "${DEF-x}"}}}})
    assert generate_stack(cfg)["vars"] == {"TAG": True, "URL": False, "PLAIN": False, "DEF": True}


def test_variable_precedence(project, monkeypatch):
    cfg = project(
        {"services": {"a": {"image": "a", "env_file": ".env.a"}}},
        {".env.a": "FROM_SERVER=dev\nFROM_DEPLOY=dev\nFROM_LOCAL=dev\nFROM_SHELL=dev\n",
         ".env.deploy": "FROM_SERVER=deploy\nFROM_DEPLOY=deploy\n"},
    )
    monkeypatch.setenv("FROM_SHELL", "shell")
    a = generate_stack(cfg)
    env, origin, missing = resolve_variables(cfg, a, {"FROM_SERVER": "server", "OTHER": "kept"}, override=False)
    assert env == {"FROM_SERVER": "server", "FROM_DEPLOY": "deploy", "FROM_LOCAL": "dev",
                   "FROM_SHELL": "shell", "OTHER": "kept"}
    assert origin["FROM_LOCAL"] == LOCAL_ORIGIN
    assert origin["FROM_SHELL"] == "local environment"
    assert missing == []
    env, _, _ = resolve_variables(cfg, a, {"FROM_SERVER": "server"}, override=True)
    assert env["FROM_SERVER"] == "deploy"


def test_missing_required_variable(project):
    cfg = project({"services": {"a": {"image": "a", "environment": {"DB": "${DB_URL}"}}}})
    _, _, missing = resolve_variables(cfg, generate_stack(cfg), {}, False)
    assert missing == ["DB_URL"]


def test_dump_stack_has_header_and_valid_yaml(project):
    import yaml

    cfg = project({"services": {"web": {"build": "."}}})
    text = dump_stack(generate_stack(cfg)["stack"], cfg)
    assert text.startswith("# Generated by stackship")
    assert yaml.safe_load(text)["services"]["web"]["image"] == "my-app-web:${DEPLOY_TAG}"


def test_published_ports_variants():
    svc = {"ports": ["8080:80", "127.0.0.1:9000:9000", "53:53/udp", "3000-3005:3000-3005", "80",
                     {"published": 7000, "target": 7000}, {"published": "7001", "protocol": "udp"}]}
    assert published_ports(svc) == [("", 8080), ("127.0.0.1", 9000), ("", 3000), ("", 7000)]


def test_split_volume_and_is_bind():
    assert split_volume("./a:/b:ro") == ("./a", "/b", ["ro"])
    assert split_volume("C:\\data:/d:rw") == ("C:\\data", "/d", ["rw"])
    assert split_volume("named") == (None, "named", [])
    assert is_bind("./x") and is_bind("../x") and is_bind("~/x") and is_bind("C:/x")
    assert not is_bind("named_volume")
