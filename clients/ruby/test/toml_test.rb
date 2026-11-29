# frozen_string_literal: true

require_relative 'test_helper'

class TOMLTest < Minitest::Test
  def test_parses_strings_and_comments
    text = <<~TOML
      # client configuration
      url = "https://vault.example"   # trailing comment
      key = '~/.ssh/rvault_api'
      ca="C:\\\\certs\\\\ca.pem \\u00e9\\t"
    TOML

    assert_equal({ 'url' => 'https://vault.example', 'key' => '~/.ssh/rvault_api', 'ca' => "C:\\certs\\ca.pem é\t" },
                 Rvault::TOML.parse(text))
  end

  def test_refuses_what_it_does_not_understand
    ['[section]', 'url = 1', 'url = "a', "url = 'a", 'url = "a" b', 'url', 'url = "\\q"',
     "url = \"a\"\nurl = \"b\"", 'url = """a"""', 'url = ["a"]', '"url" = "a"'].each do |text|
      assert_raises(Rvault::ConfigError, text) { Rvault::TOML.parse(text) }
    end
  end
end
