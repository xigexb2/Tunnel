# Transformations written in Lua (`t:lua:script.lua`)

A rule can name a Lua script as one of its transformations:

```
SecRule ARGS "@pm /etc/passwd /etc/shadow" \
    "id:1,phase:2,deny,t:none,t:urlDecodeUni,t:lua:/etc/modsecurity/unquote.lua"
```

The script defines `main(value)`. It returns the new value, or nothing
when the value stays as it is:

```lua
-- unquote.lua: the quoting a shell ignores
function main(value)
    if value:find("['\\^\"]") then
        return (value:gsub("['\\^\"]", ""))
    end
end
```

It is the idea of the upstream issue
[#1238](https://github.com/owasp-modsecurity/ModSecurity/issues/1238),
which no other ModSecurity engine implements: a rule set that uses it
loads here only.

## What a script is given

- **The value**, as a Lua string of the bytes (any byte, `\0` too), after
  the transformations before it in the rule. What `main` returns goes to
  the transformations after it.
- **Nothing else.** A transformation is a function of the value: there is
  no `m` table (`m.getvar`, `m.setvar`, `m.log`), unlike in the script of
  `SecRuleScript` or `exec`. The Lua standard libraries are there.
- **A Lua state that stays.** Each thread keeps one state per script and
  calls `main` in it, so the script's top level runs once per thread, not
  once per value. Globals a script writes are seen by the later calls of
  that thread only: do not keep anything in them that a result depends on.

## Where it is accepted

Wherever a rule's transformations are written: `SecRule`, `SecAction`,
`SecDefaultAction` and `SecRuleUpdateActionById`. `t:none` clears it like
any transformation. The name `lua` is in any case; the path is looked for
as `exec` looks for its script (as written, from the working directory of
the process), and must end in `.lua`. The transformation names of
`m.getvar` in another script are the built-in ones only.

## Errors

When the rules are loaded, the script is compiled and run once; the load
fails when the file is not found, does not compile, raises an error or
does not define `main`.

For a value, when `main` raises an error or returns something that is
not a string or `nil`, the value stays as it was, the rule goes on with
it, and the debug log says so at level 2 (`Failed to execute lua script:
...`). A script can not block a request by failing.

## Cost

A call is about 0.4 µs for a short value, plus what the script does: far
less than `SecRuleScript`, which makes a Lua state for every run. But the
engine cannot look into a script, so for a rule that has one:

- every value is given to the rule, also the plain ones (letters and
  digits) that it would skip when the operator cannot match them;
- the script runs for every value, where a built-in transformation that
  cannot change a value is not run;
- the rule is never decided when the rules are loaded.

Prefer the built-in transformations where they do the job, and put the
ones that reject most values before the script.

Without the `lua` feature a rule with `t:lua:` is refused: "Lua support
was not enabled."
