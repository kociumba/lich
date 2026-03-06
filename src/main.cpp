#include <ffi.h>
#include <ffitarget.h>
#include <lookup_table.h>
#include <cstdarg>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <lexertk.hpp>
#include <optional>
#include <print>
#include <replxx.hxx>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

#if defined(_WIN32)

#include <windows.h>
#include <Pe/Pe.hpp>
#define supported_format state_t::binary_type::PE

#elif defined(__unix__)

#include <elfio/elfio.hpp>
#define supported_format state_t::binary_type::ELF

#else

#error lich only supports ELF and PE formats, on windows and unix platoforms

#endif

enum class _lich_type { i32, i64, f32, f64, string, void_ };

struct lich_type {
    _lich_type base;
    bool is_pointer = false;
};

struct state_t {
    int exit_code = 0;

    bool running = true;
    std::string input;

    enum binary_type { NA, ELF, PE };
    struct binary_t {
        binary_type type = binary_type::NA;
        void* handle = nullptr;
        std::unordered_map<std::string, void*> symbols;
    };
    std::unordered_map<std::string, binary_t> bins;

    struct ffi {
        std::string symbol;

        ffi_cif cif;
        std::vector<ffi_type*> args;
        std::vector<void*> values;
        ffi_type* return_type = &ffi_type_void;
        ffi_arg ret;

        struct arg_storage {
            lich_type type;
            std::variant<int32_t, int64_t, float, double, std::string, void*> data;
        };
        std::vector<arg_storage> storage;
    };

    std::vector<ffi> call_stack;
} s;

static ffi_type* to_ffi_type(lich_type t) {
    if (t.is_pointer) return &ffi_type_pointer;
    switch (t.base) {
        case _lich_type::i32:
            return &ffi_type_sint32;
        case _lich_type::i64:
            return &ffi_type_sint64;
        case _lich_type::f32:
            return &ffi_type_float;
        case _lich_type::f64:
            return &ffi_type_double;
        case _lich_type::string:
            return &ffi_type_pointer;
        case _lich_type::void_:
            return &ffi_type_void;
    }
    return &ffi_type_void;
}

static std::optional<_lich_type> parse_type(std::string_view s) {
    if (s == "i32") return _lich_type::i32;
    if (s == "i64") return _lich_type::i64;
    if (s == "f32") return _lich_type::f32;
    if (s == "f64") return _lich_type::f64;
    if (s == "str") return _lich_type::string;
    if (s == "void") return _lich_type::void_;
    return std::nullopt;
}

static std::optional<lich_type> parse_lich_type(std::string_view s) {
    bool ptr = s.ends_with('*');
    if (ptr) s = s.substr(0, s.size() - 1);
    auto base = parse_type(s);
    if (!base) return std::nullopt;
    return lich_type{*base, ptr};
}

using cmd_args_t = std::vector<std::string_view>;

state_t::binary_t get_format(const std::string& filePath) {
    state_t::binary_t bin;

    std::ifstream file(filePath, std::ios::binary);
    if (!file) return bin;

    char magic[4] = {0};
    file.read(magic, 4);
    file.close();

    if (magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
        bin.type = state_t::binary_type::ELF;
    } else if (magic[0] == 'M' && magic[1] == 'Z') {
        bin.type = state_t::binary_type::PE;
    }

    return bin;
}

using cmd_fn = void (*)(cmd_args_t);

void exit(cmd_args_t) { s.running = false; }
void list(cmd_args_t) {
    size_t idx = 1;
    for (auto [name, _] : s.bins) {
        std::println("{}: '{}'", idx, name);
        idx++;
    }
}

void* get_self() {
#if defined(_WIN32)
    return GetModuleHandleA(NULL);
#else
    return dlopen(NULL, RTLD_LAZY);
#endif
    std::unreachable();
}

// TODO: no error handling here
void* get_symbol_addr(void* handle, const char* sym) {
#if defined(_WIN32)
    return GetProcAddress((HMODULE)handle, sym);
#else
    return dlsym(handle, sym);
#endif
    std::unreachable();
}

static bool load_elf(const std::string& path, state_t::binary_t& bin) {
#if defined(__unix__)
    ELFIO::elfio reader;
    if (!reader.load(path)) {
        std::println("load: elfio could not parse '{}'", path);
        return false;
    }

    if (reader.get_type() != ET_DYN) {
        // TODO: support static libs and position-independent executables
        std::println(
            "load: '{}' is not a shared library (ET_DYN); "
            "only .so files are currently supported",
            path);
        return false;
    }

    void* handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        std::println("load: dlopen failed for '{}': {}", path, dlerror());
        return false;
    }
    bin.handle = handle;

    for (const auto& section : reader.sections) {
        if (section->get_type() != SHT_DYNSYM) continue;

        ELFIO::symbol_section_accessor syms(reader, section);
        for (ELFIO::Elf_Xword i = 0; i < syms.get_symbols_num(); ++i) {
            std::string name;
            ELFIO::Elf64_Addr value = 0;
            ELFIO::Elf_Xword size = 0;
            unsigned char bind = 0;
            unsigned char type = 0;
            ELFIO::Elf_Half section_idx = 0;
            unsigned char other = 0;

            syms.get_symbol(i, name, value, size, bind, type, section_idx, other);

            if (name.empty() || section_idx == SHN_UNDEF) continue;

            void* sym = dlsym(handle, name.c_str());
            if (!sym) continue;

            bin.symbols[name] = sym;
        }
        break;
    }

    std::println("load: '{}' | {} symbol(s) loaded", path, bin.symbols.size());
    return true;
#else
    return false;
#endif
}

static bool load_pe(const std::string& path, state_t::binary_t& bin) {
#if defined(_WIN32)
    HMODULE handle = LoadLibraryA(path.c_str());
    if (!handle) {
        std::println("load: LoadLibrary failed for '{}' (error {})", path, GetLastError());
        return false;
    }
    bin.handle = static_cast<void*>(handle);

    const auto pe = Pe::PeNative::fromModule(handle);
    for (const auto& exp : pe.exports()) {
        if (exp.type() != Pe::ExportType::exact) continue;
        if (!exp.name() || exp.name()[0] == '\0') continue;

        bin.symbols[exp.name()] = const_cast<void*>(exp.address());
    }

    std::println("load: '{}' | {} symbol(s) loaded", path, bin.symbols.size());
    return true;
#else
    return false;
#endif
}

void load(cmd_args_t args) {
    if (args.empty()) {
        std::println("load: requires a path argument");
        return;
    }

    std::string path{args[0]};
    auto bin = get_format(path);

    if (bin.type == state_t::binary_type::NA) {
        std::println("load: format of '{}' could not be determined", path);
        return;
    }

    if (bin.type != supported_format) {
        std::println("load: format of '{}' is unsupported on this platform", path);
        return;
    }

    bool ok = false;
#if defined(_WIN32)
    ok = load_pe(path, bin);
#elif defined(__unix__)
    ok = load_elf(path, bin);
#endif

    if (ok) { s.bins[path] = std::move(bin); }
}

void list_symbols(cmd_args_t args) {
    if (args.empty()) {
        for (const auto& [name, bin] : s.bins) {
            std::println("  {:3}  {}", bin.symbols.size(), name);
        }
        return;
    }

    std::string_view pattern = args[0];

    bool search_symbols = false;
    bool exact_module = false;

    if (!pattern.empty()) {
        if (pattern.starts_with(':')) {
            search_symbols = true;
            pattern.remove_prefix(1);
        } else if (pattern.starts_with('=')) {
            exact_module = true;
            pattern.remove_prefix(1);
        }
    }

    bool found_any = false;

    for (const auto& [modname, bin] : s.bins) {
        bool module_match = false;

        if (exact_module) {
            module_match = (modname == pattern);
        } else {
            module_match = modname.find(pattern) != std::string::npos;
        }

        if (search_symbols) {
            for (const auto& [sym, _] : bin.symbols) {
                if (sym.find(pattern) != std::string::npos) {
                    if (!found_any) {
                        std::println("Symbol search '{}':", pattern);
                        found_any = true;
                    }
                    std::println("\t{:<40}  {}", sym, modname);
                }
            }
        } else if (module_match || pattern.empty()) {
            if (!found_any) found_any = true;
            std::println("module: {}  ({} symbols)", modname, bin.symbols.size());

            if (args.size() >= 2) {
                std::string_view sym_filter = args[1];
                for (const auto& [sym, _] : bin.symbols) {
                    if (sym.find(sym_filter) != std::string::npos) { std::println("  {}", sym); }
                }
            } else {
                for (const auto& [sym, _] : bin.symbols) {
                    std::println("\t{}", sym);
                }
            }
        }
    }

    if (!found_any && !pattern.empty()) { std::println("Nothing found for '{}'", pattern); }
}

inline ktl::lookup_table commands({
    std::pair<std::string, cmd_fn>{"exit", &exit},
    std::pair<std::string, cmd_fn>{"list", &list},
    std::pair<std::string, cmd_fn>{"load", &load},
    std::pair<std::string, cmd_fn>{"symbols", &list_symbols},
});

// inline std::vector<std::string> runtime_funcs({"printf"});

std::string trim(const std::string& s) {
    const std::string whitespace = " \t\n\r\f\v";
    size_t start = s.find_first_not_of(whitespace);
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(whitespace);
    return s.substr(start, end - start + 1);
}

static std::string_view trim(std::string_view s) {
    const std::string_view whitespace = " \t\n\r\f\v";
    size_t a = s.find_first_not_of(whitespace);
    if (a == std::string_view::npos) return {};
    size_t b = s.find_last_not_of(whitespace);
    return s.substr(a, b - a + 1);
}

void parse_commands(const std::string& input) {
    std::vector<std::string_view> tokens;
    std::string_view sv{input};

    size_t pos = 0;
    while (pos < sv.size()) {
        size_t start = sv.find_first_not_of(" \t", pos);
        if (start == std::string_view::npos) break;
        size_t end = sv.find_first_of(" \t", start);
        if (end == std::string_view::npos) end = sv.size();
        tokens.emplace_back(sv.substr(start, end - start));
        pos = end;
    }

    if (tokens.empty()) return;

    std::string cmd{tokens[0]};
    cmd = trim(cmd);
    auto* action = commands.find_comptime(cmd);

    if (!action) {
        std::println("unknown command: '{}'", cmd);
        // s.exit_code = 1;
        // exit({});
        return;
    }

    std::invoke(*action, cmd_args_t(tokens.begin() + 1, tokens.end()));
    return;
}

void call() {
    while (!s.call_stack.empty()) {
        auto& call = s.call_stack.back();
        void* handle = nullptr;
        for (auto& [name, bin] : s.bins) {
            if (bin.symbols.contains(call.symbol)) {
                handle = bin.symbols[call.symbol];
                break;
            }
        }

        if (handle) {
            std::println("func {} resolved at {}", call.symbol, handle);
            ffi_call(&call.cif, (void (*)())handle, &call.ret, call.values.data());
        } else {
            std::println("Error: Could not resolve symbol {}", call.symbol);
        }

        s.call_stack.pop_back();
    }
}

static bool parse_argument(const lexertk::generator& gen, size_t& pos, state_t::ffi& c) {
    using tt = lexertk::token::token_type;

    if (pos >= gen.size()) return false;

    const auto& val_tok = gen[pos];
    std::string val_str = val_tok.value;
    lich_type inferred{};

    if (val_tok.type == tt::e_string) {
        inferred.base = _lich_type::string;
    } else if (val_tok.type == tt::e_number) {
        bool has_dot = val_str.find('.') != std::string::npos;
        inferred.base = has_dot ? _lich_type::f64 : _lich_type::i64;
    } else if (val_tok.type == tt::e_symbol) {
        // TODO: treat as name when runtime is added instead of string
        inferred.base = _lich_type::string;
    } else {
        std::println("parse: unexpected token '{}' where argument value expected", val_str);
        return false;
    }

    pos++;

    if (pos + 1 < gen.size() && gen[pos].type == tt::e_colon && gen[pos + 1].type == tt::e_symbol) {
        auto explicit_t = parse_type(gen[pos + 1].value);
        if (!explicit_t) {
            std::println("parse: unknown argument type '{}'", gen[pos + 1].value);
            return false;
        }
        inferred.base = *explicit_t;
        pos += 2;
    }

    if (inferred.base == _lich_type::void_) {
        std::println("parse: 'void' is not a valid argument type");
        return false;
    }

    state_t::ffi::arg_storage st;
    st.type = inferred;

    switch (inferred.base) {
        case _lich_type::i32:
            st.data = static_cast<int32_t>(std::stol(val_str));
            break;
        case _lich_type::i64:
            st.data = std::stoll(val_str);
            break;
        case _lich_type::f32:
            st.data = std::stof(val_str);
            break;
        case _lich_type::f64:
            st.data = std::stod(val_str);
            break;
        case _lich_type::string: {
            char* buf = new char[val_str.size() + 1];
            std::copy(val_str.begin(), val_str.end(), buf);
            buf[val_str.size()] = '\0';
            st.data = buf;
            break;
        }
        case _lich_type::void_:
            std::println("parse: 'void' is not a valid argument type");
            return false;
    }

    c.storage.push_back(std::move(st));
    c.args.push_back(to_ffi_type(inferred));
    return true;
}

void parse() {
    trim(s.input);
    if (s.input.starts_with(':')) {
        parse_commands(s.input.substr(1));
        return;
    }

    lexertk::generator gen;
    if (!gen.process(s.input)) {
        std::println("failed to parse expression: '{}'", s.input);
        return;
    }

    lexertk::helper::bracket_checker bc;
    bc.process(gen);
    if (!bc.result()) {
        std::println("parse: mismatched brackets in '{}'", s.input);
        return;
    }

    // lexertk::helper::dump(gen);

    // return;

    using tt = lexertk::token::token_type;

    size_t pos = 0;

    if (pos >= gen.size() || gen[pos].type != tt::e_symbol) {
        std::println("parse: expected function name");
        return;
    }
    std::string func = gen[pos].value;
    pos++;

    if (pos >= gen.size() || gen[pos].type != tt::e_lbracket) {
        std::println("parse: expected '(' after function name '{}'", func);
        return;
    }
    pos++;

    state_t::ffi c;
    c.symbol = func;
    c.return_type = &ffi_type_void;

    while (pos < gen.size() && gen[pos].type != tt::e_rbracket) {
        if (!parse_argument(gen, pos, c)) return;

        if (pos < gen.size() && gen[pos].type == tt::e_comma) {
            pos++;
        } else if (pos < gen.size() && gen[pos].type != tt::e_rbracket) {
            std::println("parse: expected ',' or ')' after argument, got '{}'", gen[pos].value);
            return;
        }
    }

    if (pos >= gen.size() || gen[pos].type != tt::e_rbracket) {
        std::println("parse: expected ')' to close argument list for '{}'", func);
        return;
    }
    pos++;

    if (pos + 2 < gen.size() && gen[pos].type == tt::e_sub && gen[pos + 1].type == tt::e_gt &&
        gen[pos + 2].type == tt::e_symbol) {
        auto ret_t = parse_type(gen[pos + 2].value);
        if (!ret_t) {
            std::println("parse: unknown return type '{}'", gen[pos + 2].value);
            return;
        }
        c.return_type = to_ffi_type(lich_type{*ret_t, false});
        pos += 3;
    }

    for (auto& st : c.storage) {
        std::visit([&](auto& v) { c.values.push_back(static_cast<void*>(&v)); }, st.data);
    }

    if (ffi_prep_cif(&c.cif,
            FFI_DEFAULT_ABI,
            static_cast<unsigned>(c.args.size()),
            c.return_type,
            c.args.data()) != FFI_OK) {
        std::println("parse: failed to prepare FFI call for '{}'", func);
        return;
    }

    s.call_stack.push_back(std::move(c));
    call();
}

int main(int argc, char* argv[]) {
    state_t::binary_t bin;
    bool ok;
#if defined(__unix__)
    bin.type = state_t::binary_type::ELF;
    ok = load_elf("/lib/x86_64-linux-gnu/libc.so.6", bin);
#elif defined(_WIN32)
    bin.type = state_t::binary_type::PE;
    ok = load_pe("ucrtbase.dll", bin);
#endif

    if (ok) { s.bins["runtime"] = std::move(bin); }
    // bin = {};

    // bin.type = supported_format;
    // bin.handle = get_self();
    // for (auto& fn : runtime_funcs) {
    //     bin.symbols[fn] = get_symbol_addr(bin.handle, fn.c_str());
    // }

    // s.bins["runtime"] = std::move(bin);

    if (argc > 1) {
        for (int i = 1; i < argc; i++) {
            namespace fs = std::filesystem;
            if (!fs::exists(argv[i])) {
                std::println("path '{}' does not exist or can not be opened", argv[i]);
                continue;
            }
            load({argv[i]});
        }
    }

    replxx::Replxx rx;

    rx.set_max_history_size(100);
    rx.set_word_break_characters(" \t\n\r\f\v,():");

    rx.set_completion_callback(
        [&](std::string const& input, int& contextLen) -> replxx::Replxx::completions_t {
            replxx::Replxx::completions_t comps;

            if (input.starts_with(':')) {
                std::string cmd = input.substr(1);
                for (auto& [name, _] : commands.comptime_data) {
                    if (name == "load") { name += " [path]"; }
                    comps.push_back(name);
                }
            }

            return comps;
        });

    while (s.running && s.exit_code == 0) {
        const char* res = rx.input("lich > ");
        if (res == nullptr) { break; }

        s.input = std::string(res);
        if (s.input.empty()) { continue; }

        rx.history_add(s.input);

        parse();
    }

    return s.exit_code;
}