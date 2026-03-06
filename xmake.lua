add_rules("mode.debug", "mode.release")
add_repositories("vendor vendor")

add_requires("libffi", "replxx", "ktl 23784d5")

if is_plat("windows") then
    add_requires("formatpe 03ba03d")
end

if is_plat("unix") then 
    add_requires("elfio")
end

set_languages("cxx23")

target("lich")
    add_files("src/**.cpp")
    add_headerfiles("src/**.h")
    add_includedirs("vendor/lexertk")
    add_packages("libffi", "replxx", "ktl")

    if is_plat("windows") then
        add_packages("formatpe")
    end

    if is_plat("unix") then 
        add_packages("elfio")
    end

target("libtest")
    set_kind("shared")
    add_files("tests/libtest.c")
    add_rules("utils.symbols.export_list", {symbols = {
        "add",
        "increment",
        "make_greet",
        "greet",
        "say_hello",
        "square"
    }})
