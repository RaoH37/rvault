# frozen_string_literal: true

module Rvault
  # SSH wire encoding (RFC 4251): uint32 big-endian and length-prefixed
  # strings.
  module Wire
    module_function

    # @return [String] a length-prefixed string
    def string(bytes)
      bytes = bytes.b
      [bytes.bytesize].pack('N') + bytes
    end

    # @return [String] a uint32, big-endian
    def uint32(value)
      [value].pack('N')
    end

    # Reads SSH wire data.
    class Reader
      def initialize(data)
        @data = data.b
        @pos = 0
      end

      def byte
        bytes(1).unpack1('C')
      end

      def uint32
        bytes(4).unpack1('N')
      end

      def string
        bytes(uint32)
      end

      def eof?
        @pos >= @data.bytesize
      end

      # @return [String] the next count bytes
      def bytes(count)
        raise ArgumentError, 'truncated SSH data' if count > @data.bytesize - @pos

        chunk = @data.byteslice(@pos, count)
        @pos += count
        chunk
      end
    end
  end
end
