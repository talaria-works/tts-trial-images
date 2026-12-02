# The rules every Dockerfile here follows (conftest test --namespace dockerfile; hk's conftest step, tests/test_policy.py).
package dockerfile

import rego.v1

# The named contexts the bake files give the recipes (docker-bake.hcl, models/*/model.hcl). A new context name is added
# here too, so that a FROM or COPY --from naming anything else is read as what it is: an image reference.
named_contexts := {"base", "src", "patches", "qa", "lock", "folivox", "uv", "model"}

# conftest test passes the instructions as one list; conftest parse prints them inside another. Either reads the same.
instructions contains i if {
	walk(input, [_, i])
	is_object(i)
	i.Cmd
}

# Stage names (FROM ... AS name).
stages contains lower(i.Value[2]) if {
	some i in instructions
	i.Cmd == "from"
	count(i.Value) == 3
	lower(i.Value[1]) == "as"
}

known_source(name) if named_contexts[name]

known_source(name) if stages[lower(name)]

flag_value(i, prefix) := v if {
	some f in i.Flags
	startswith(f, prefix)
	v := substring(f, count(prefix), -1)
}

# Every input is a named context (a pinned git URL, a folder or another target) or an earlier stage, never the main
# build context and never an image: that is what tools/tags.py hashes, so anything else would change an image without
# changing its tag.
deny contains msg if {
	some i in instructions
	i.Cmd == "copy"
	not flag_value(i, "--from=")
	msg := sprintf("COPY %v reads the main build context: copy from a named context (COPY --from=<context>)", [i.Value])
}

deny contains msg if {
	some i in instructions
	i.Cmd == "copy"
	source := flag_value(i, "--from=")
	not known_source(source)
	msg := sprintf("COPY --from=%v: not a named context or stage (an image here is unpinned and unhashed)", [source])
}

# ADD fetches what nothing pins or hashes here; a git URL or a folder goes in as a named context instead.
deny contains msg if {
	some i in instructions
	i.Cmd == "add"
	msg := sprintf("ADD %v: use a named context in the model's model.hcl instead", [i.Value])
}

# A bind mount reads files into a RUN: from the main context (which tags.py does not hash) unless it names a context.
deny contains msg if {
	some i in instructions
	i.Cmd == "run"
	some f in i.Flags
	startswith(f, "--mount=")
	contains(f, "type=bind")
	not bind_from_known(f)
	msg := sprintf("RUN %v: a bind mount must read a named context or stage (from=<context>)", [f])
}

bind_from_known(flag) if {
	some part in split(substring(flag, count("--mount="), -1), ",")
	startswith(part, "from=")
	known_source(substring(part, count("from="), -1))
}

# Base images are pinned by digest in docker-bake.hcl or a model.hcl (one pin place, which Renovate updates), so a FROM
# names a build argument, a named context or an earlier stage, never an image of its own.
deny contains msg if {
	some i in instructions
	i.Cmd == "from"
	image := i.Value[0]
	not startswith(image, "${")
	not known_source(image)
	msg := sprintf("FROM %v: pin the image in the model.hcl and name its build argument here (FROM ${BASE})", [image])
}

secret_name(name) if regex.match("(?i)(^|_)(token|secret|password|passwd|api_?key|private_?key|credentials?)$", name)

# A switch that turns a credential off (REQUIRE_API_KEY=0) holds no credential.
switch_value(v) if lower(v) in {"", "0", "1", "true", "false", "yes", "no"}

env_pairs(i) := [[i.Value[n], i.Value[n + 1]] | some n in numbers.range(0, count(i.Value) - 2); n % 2 == 0]

# The images are public in effect: no credential is ever baked into one.
deny contains msg if {
	some i in instructions
	i.Cmd == "env"
	some pair in env_pairs(i)
	secret_name(pair[0])
	not switch_value(pair[1])
	msg := sprintf("ENV %v: a credential never goes in an image (use RUN --mount=type=secret)", [pair[0]])
}

deny contains msg if {
	some i in instructions
	i.Cmd == "arg"
	some decl in i.Value
	name := split(decl, "=")[0]
	secret_name(name)
	msg := sprintf("ARG %v: a credential never goes in an image (use RUN --mount=type=secret)", [name])
}
