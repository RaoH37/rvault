# frozen_string_literal: true

require 'time'

module Rvault
  # A credential returned by the server. content is the secret; it is nil
  # in the result of Client#list, and never shown by #inspect.
  Credential = Data.define(:id, :name, :description, :format, :content, :created_at, :updated_at) do
    # Builds a credential from the JSON object of the API.
    def self.from_api(hash)
      new(id: hash.fetch('id'), name: hash.fetch('name'), description: hash.fetch('description', ''),
          format: hash.fetch('format'), content: hash['credentials'],
          created_at: Time.iso8601(hash.fetch('created_at')), updated_at: Time.iso8601(hash.fetch('updated_at')))
    end

    def inspect
      secret = content.nil? ? 'nil' : '[REDACTED]'
      "#<data #{self.class} id=#{id}, name=#{name.inspect}, format=#{format.inspect}, content=#{secret}>"
    end
    alias_method :to_s, :inspect

    def pretty_print(pp)
      pp.text(inspect)
    end
  end
end
