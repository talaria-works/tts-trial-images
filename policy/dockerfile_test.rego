package dockerfile_test

import rego.v1

import data.dockerfile

from_arg := {"Cmd": "from", "Value": ["${BASE}"]}

copy_named := {"Cmd": "copy", "Flags": ["--from=src"], "Value": [".", "/src"]}

test_a_recipe_that_follows_the_rules_passes if {
	count(dockerfile.deny) == 0 with input as [[from_arg, copy_named, {"Cmd": "run", "Value": ["make"]}]]
	count(dockerfile.deny) == 0 with input as [{"Cmd": "from", "Value": ["base"]}, copy_named]
	count(dockerfile.deny) == 0 with input as [from_arg, {"Cmd": "env", "Value": ["REQUIRE_API_KEY", "0"]}]
	stage := {"Cmd": "from", "Value": ["${CUDA_DEVEL}", "AS", "build"]}
	copy_stage := {"Cmd": "copy", "Flags": ["--from=build"], "Value": ["/opt", "/opt"]}
	count(dockerfile.deny) == 0 with input as [stage, from_arg, copy_stage]
	bind_named := {"Cmd": "run", "Flags": ["--mount=type=bind,from=src,target=/s"], "Value": ["make"]}
	count(dockerfile.deny) == 0 with input as [from_arg, bind_named]
}

test_copy_from_the_main_context_is_denied if {
	some m in dockerfile.deny with input as [from_arg, {"Cmd": "copy", "Flags": [], "Value": ["app", "/srv/app"]}]
	contains(m, "reads the main build context")
	some n in dockerfile.deny with input as [from_arg, {"Cmd": "copy", "Flags": ["--chmod=0755"], "Value": ["x", "/x"]}]
	contains(n, "reads the main build context")
}

test_copy_from_an_image_is_denied if {
	some m in dockerfile.deny with input as [from_arg, {"Cmd": "copy", "Flags": ["--from=alpine:latest"], "Value": ["/x", "/x"]}]
	contains(m, "not a named context or stage")
	some n in dockerfile.deny with input as [from_arg, {"Cmd": "copy", "Flags": ["--from=busybox"], "Value": ["/x", "/x"]}]
	contains(n, "not a named context or stage")
}

test_add_is_denied if {
	some m in dockerfile.deny with input as [from_arg, {"Cmd": "add", "Flags": ["--checksum=sha256:00"], "Value": ["https://example.com/x.tgz", "/x.tgz"]}]
	contains(m, "named context")
}

test_a_bind_mount_of_the_main_context_is_denied if {
	some m in dockerfile.deny with input as [from_arg, {"Cmd": "run", "Flags": ["--mount=type=bind,target=/ctx"], "Value": ["ls /ctx"]}]
	contains(m, "bind mount")
	some n in dockerfile.deny with input as [from_arg, {"Cmd": "run", "Flags": ["--mount=type=bind,from=alpine,target=/a"], "Value": ["ls"]}]
	contains(n, "bind mount")
}

test_a_literal_base_image_is_denied if {
	some m in dockerfile.deny with input as [{"Cmd": "from", "Value": ["ubuntu:24.04"]}]
	contains(m, "pin the image")
	some n in dockerfile.deny with input as [{"Cmd": "from", "Value": ["python"]}]
	contains(n, "pin the image")
	some o in dockerfile.deny with input as [{"Cmd": "from", "Value": ["ghcr.io/x/y@sha256:00", "AS", "b"]}]
	contains(o, "pin the image")
}

test_a_credential_in_env_or_arg_is_denied if {
	some m in dockerfile.deny with input as [from_arg, {"Cmd": "env", "Value": ["HF_TOKEN", "x"]}]
	contains(m, "credential")
	some k in dockerfile.deny with input as [from_arg, {"Cmd": "env", "Value": ["API_KEY", "abc"]}]
	contains(k, "credential")
	some n in dockerfile.deny with input as [from_arg, {"Cmd": "arg", "Value": ["GITHUB_PASSWORD=x"]}]
	contains(n, "credential")
	count(dockerfile.deny) == 0 with input as [from_arg, {"Cmd": "env", "Value": ["MODEL_PORT", "8080"]}]
}
