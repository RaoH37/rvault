# frozen_string_literal: true

module Rvault
  # Reads the subset of TOML used by client.toml: comments, blank lines and
  # "key = string" lines (basic or literal strings). Anything else is refused
  # rather than misread.
  module TOML
    BASIC_STRING = /\A"((?:[^"\\]|\\.)*)"(.*)\z/m
    ESCAPE = /\\(u\h{4}|U\h{8}|.)/m
    ESCAPES = { 'b' => "\b", 't' => "\t", 'n' => "\n", 'f' => "\f", 'r' => "\r", '"' => '"', '\\' => '\\' }.freeze

    module_function

    # @return [Hash{String => String}]
    def parse(text, path = 'config')
      text.each_line.with_index(1).each_with_object({}) do |(line, number), result|
        line = line.strip
        next if line.empty? || line.start_with?('#')

        key, value = parse_line(line, "#{path}:#{number}")
        raise ConfigError, "#{path}:#{number}: duplicate key #{key}" if result.key?(key)

        result[key] = value
      end
    end

    def parse_line(line, where)
      m = line.match(/\A([A-Za-z0-9_-]+)\s*=\s*(.*)\z/)
      raise ConfigError, "#{where}: unsupported TOML (expected key = \"string\")" unless m

      value, rest = parse_string(m[2], where)
      rest = rest.strip
      raise ConfigError, "#{where}: unexpected text after the value" unless rest.empty? || rest.start_with?('#')

      [m[1], value]
    end

    def parse_string(text, where)
      case text[0]
      when "'"
        close = text.index("'", 1) or raise ConfigError, "#{where}: unterminated string"
        [check_chars(text[1...close], where), text[(close + 1)..]]
      when '"'
        parse_basic(text, where)
      else
        raise ConfigError, "#{where}: unsupported TOML value (expected a quoted string)"
      end
    end

    def parse_basic(text, where)
      m = text.match(BASIC_STRING)
      raise ConfigError, "#{where}: unterminated string" unless m

      [check_chars(m[1].gsub(ESCAPE) { unescape(::Regexp.last_match(1), where) }, where), m[2]]
    end

    # @return [String] the character of an escape sequence (without the
    #   backslash)
    def unescape(seq, where)
      return ESCAPES[seq] if ESCAPES.key?(seq)
      raise ConfigError, "#{where}: invalid escape in string" unless seq.length > 1

      [seq[1..].to_i(16)].pack('U')
    rescue RangeError
      raise ConfigError, "#{where}: invalid escape in string"
    end

    def check_chars(value, where)
      raise ConfigError, "#{where}: control character in string" if value.match?(/[\x00-\x08\x0a-\x1f\x7f]/)

      value
    end
  end
end
